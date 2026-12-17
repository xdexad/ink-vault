"""inkvaultd: wires the device owner, the fill runner, agent health, HTTP API and control socket."""
import os
import signal
import threading
import time

from . import __version__
from .clocksync import ClockSync
from .ctl import CtlServer
from .devicemgr import DeviceManager, MockBoard
from .events import Bus, scrub
from .filljob import FillRunner, notify
from .hostpage import HostPage
from .hoststatus import HostStatus
from .httpapi import ApiServer
from .llmctl import AgentHealth
from .ops import OP_KINDS, Ops
from .settings import Settings
from .window import open_demo_page, open_window

DEFAULT_PORT = 8790
VIEWS_OK = ("device", "vault", "history", "backup", "settings", "setup")
# App gate: what needs the owner's verified, unlocked InkVault
GATED_OPS = {"session", "refresh", "put", "delete", "totp", "demo", "backup", "restore", "settings_restore", "settings",
             "setting", "audit"}
USER_SETTINGS = ("model", "model_autostart", "open_on_connect", "host_stats", "notify_fill", "notify_clock",
                 "notify_expiry", "notify_backup", "tz_follow", "host_page", "page_gauges",
                 "page_ci_repo", "page_ics", "page_mail")       # what the UI may change through /api/settings
# not here: page_cmd and limits_file (a command line and a file path are set in settings.json by hand only)
GATE_TEXT = {
    "no_device": "Connect your InkVault.",
    "not_set_up": "Set up first: confirm that the connected InkVault is yours (Setup guide, step 1).",
    "other_device": "This is not the InkVault you set up. Nothing is filled or read with it.",
    "not_genuine": "This device does not prove it is the InkVault this computer paired with (device check failed). "
                   "Do not type the PIN on it. Nothing is filled or read with it.",
    "locked": "Unlock InkVault on the device (the PIN is entered only there).",
}


def _tail(uid):
    return ("…" + uid[-8:]) if uid and len(uid) > 8 else uid
DOCTOR_EVERY_S = 60


class App:
    def __init__(self, *, mock=False, mock_approve="buttons", mock_vault=None, port=DEFAULT_PORT,
                 device_port=None, fill_mode="agent", llm=True, ctl_path=None, notifier=notify,
                 verbose=False, poll_s=2.0, flows=True, pin_off_declared=False, auto_open=False,
                 opener=None, follow_tz=False):
        if fill_mode == "stub" and not mock:
            raise ValueError("the stub fill sends a fixed plan: allowed only with --mock")
        self.started = time.time()
        # debug build without a PIN, declared at start (--pin-off / INKVAULT_PIN_OFF=1) until the
        # firmware reports it itself (GET_INFO bit 13 -> info()["pin_off"], which then wins)
        self.pin_off_declared = pin_off_declared or os.environ.get("INKVAULT_PIN_OFF") == "1"
        self.stopping = False
        self.bus = Bus()
        self.board = MockBoard(self.bus, vault=mock_vault, approve=mock_approve) if mock else None
        self.devices = DeviceManager(self.bus, mock=self.board, port=device_port, poll_s=poll_s,
                                     retry_s=poll_s)
        self.settings = Settings(self.bus)
        self.fills = FillRunner(self.bus, self.devices, mode=fill_mode, notifier=notifier, flows=flows,
                                llm=lambda: llm and self.settings.get("model") != "off")
        self.health = AgentHealth(self.bus)
        self.ops = Ops(self.bus, self.devices)
        self.http = ApiServer(self, port=port, verbose=verbose)
        self.ctl_server = CtlServer(self, ctl_path)
        self._done = threading.Event()
        self.auto_open = auto_open             # only the real daemon (tests and ui_check: off)
        self._opener = opener or self.open_ui
        self._was_connected = False
        self._last_auto_open = 0.0
        self._ui_ack = threading.Event()
        self._window_opener = open_window
        self._gate_lock = threading.RLock()
        self._gate_last = None
        self.bus.hooks.append(self._gate_hook)
        self.bus.hooks.append(self._auto_open_hook)
        self.clock = ClockSync(self.bus, self.devices,
                               allowed=lambda: self.gate()["state"] in ("ok", "locked"),   # clock sync: owner's device only
                               # only the real daemon asks on its own (tests / ui_check: off)
                               tz_follow=lambda: follow_tz and self.settings.get("tz_follow") is not False,
                               tz_allowed=lambda: self.gate()["ok"], on_settings=self._device_settings_changed)
        self.host_status = HostStatus(self.bus, self.devices, self.settings, self.ops,     # idle-screen numbers and codes: also
                                      allowed=lambda: self.gate()["state"] in ("ok", "locked"))  # locked (numbers)
        self.host_page = HostPage(self.bus, self.devices, self.settings,                  # the status page: the owner's
                                  allowed=lambda: self.gate()["ok"])                       # verified, unlocked device

    # -- lifecycle -------------------------------------------------------------

    def start(self):
        self.devices.start()
        self.clock.start()
        self.host_status.start()
        self.host_page.start()
        threading.Thread(target=self.http.serve_forever, name="http", daemon=True).start()
        self.ctl_server.serve_in_thread()
        threading.Thread(target=self._doctor_loop, name="doctor-loop", daemon=True).start()
        self.bus.publish("log", {"msg": "inkvaultd %s on 127.0.0.1:%d (%s device, %s fill)" % (
            __version__, self.http.port, "mock" if self.board else "real", self.fills.mode)})

    def stop(self):
        if self.stopping:
            return
        self.stopping = True
        self.bus.publish("log", {"msg": "inkvaultd stopping"})
        self.http.shutdown()
        self.http.server_close()
        self.ctl_server.shutdown()
        self.ctl_server.server_close()
        self.clock.stop()
        self.host_status.stop()
        self.host_page.stop()
        self.devices.stop()
        self._done.set()

    def wait(self):
        self._done.wait()

    def _doctor_loop(self):
        while not self.stopping:
            self.health.refresh()
            self._done.wait(DOCTOR_EVERY_S)

    # -- shared by HTTP and the control socket -----------------------------------

    def gate(self):
        """App gate: the full app works only with the owner's InkVault, connected and unlocked."""
        d = self.devices.state()
        mine = self.settings.get("device_uid")
        if d["connected"] and d.get("uid") and not mine and self.settings.get("device_tofu"):
            # trust on first use: the first InkVault this app sees becomes its device (logged); another
            # one later is refused until the owner chooses "Use this device instead" (remember)
            if self.settings.update({"device_uid": d["uid"]})[0]:
                mine = d["uid"]
                self.bus.publish("log", {"msg": "first InkVault seen (%s): remembered as this app's device" % _tail(mine)})
        if not d["connected"]:
            st = "no_device"
        elif not mine:
            st = "not_set_up"
        elif d.get("uid") != mine:
            st = "other_device"
        elif d.get("proof") == "different":
            st = "not_genuine"                                 # same uid, but not the same chip (device proof)
        elif not d.get("unlocked"):
            st = "locked"
        else:
            st = "ok"
        ds = self.ops.device_settings or {}
        pin_off, pin_src = d.get("pin_off"), "device"          # GET_INFO bit 13 once the firmware sends it
        if pin_off is None and "pin" in ds:
            pin_off = ds.get("pin") == "off"
        if pin_off is None and d["connected"] and self.pin_off_declared:
            pin_off, pin_src = True, "declared"                # until then: the developer says so at daemon start
        return {"state": st, "ok": st == "ok", "text": GATE_TEXT.get(st, ""), "pin_off": pin_off,
                "pin_off_source": pin_src if pin_off else None,
                "mine": _tail(mine), "connected_uid": _tail(d.get("uid")),
                "verified_by": "device id" + (" + device proof" if d.get("proof") == "verified" else "")
                               + (" + pairing key" if d.get("secure") else ""),
                "proof": d.get("proof"),
                "code": d.get("fp_code") if st in ("locked", "ok") else None}   # what its lock screen shows

    def _gate_hook(self, ev):
        """Publish a `gate` event whenever the app gate changes (device, settings or device-settings change)."""
        if ev["type"] not in ("device", "settings", "vault"):
            return
        with self._gate_lock:                 # re-entrant: trust on first use publishes `settings` from gate()
            g = scrub(self.gate())
            if g != self._gate_last:
                old, self._gate_last = self._gate_last, g
                lost = g["state"] in ("other_device", "not_set_up", "not_genuine") or \
                    (old is not None and old.get("mine") and g.get("mine") != old.get("mine"))
                if lost and (self.ops.entries or self.ops.audit or self.ops.device_settings or self.fills.history):
                    self.ops.clear_caches()                    # nothing of the old device stays
                    self.fills.history.clear()
                    self.bus.publish("log", {"msg": "this app's InkVault changed: its entry list and logs were cleared"})
                    self.bus.publish("vault", self.ops.state())
                self.bus.publish("gate", g)

    def _auto_open_hook(self, ev):
        """This app's InkVault was plugged in -> open the app window, unless one is showing."""
        if ev["type"] != "device":
            return
        now = bool(ev["data"].get("connected"))
        plugged, self._was_connected = now and not self._was_connected, now
        if not (plugged and self.auto_open and self.settings.get("open_on_connect")):
            return
        if self.gate()["state"] in ("other_device", "not_genuine") or self.http.ui_clients > 0:
            return
        if time.monotonic() - self._last_auto_open < 20:    # a flapping cable opens one window, not many
            return
        self._last_auto_open = time.monotonic()
        threading.Thread(target=self._opener, args=("device",), name="auto-open", daemon=True).start()
        self.bus.publish("log", {"msg": "InkVault plugged in: opening the app"})

    def _device_settings_changed(self, new):
        self.ops.device_settings = new
        self.bus.publish("vault", self.ops.state())

    def _gate_refusal(self):
        g = self.gate()
        return None if g["ok"] else g["text"]

    def snapshot(self):
        return scrub({
            "gate": self.gate(),
            "daemon": {"version": __version__, "pid": os.getpid(), "started": self.started,
                       "port": self.http.port, "fill_mode": self.fills.mode,
                       "fill_available": self.fills.available, "fill_running": self.fills.running,
                       "flows": self.fills.flows, "can_resume": self.fills.can_resume(),
                       "last_event": self.bus.last_id, "ui_windows": self.http.ui_clients},
            "device": self.devices.state(),
            "clock": self.clock.status,
            "host_status": self.host_status.status,
            "host_page": self.host_page.status,
            "agent": self.health.state(),
            "fills": self.fills.history[-20:],
            "vault": self.ops.state(),
            "settings": self.settings.state(),
        })

    UI_ACK_WAIT_S = 2.0

    def open_ui(self, view=None):
        """Show the app: reuse an open app window (switch its view, focus it) and open a new one only when none
        answers. An open window is known by its event stream; it confirms with POST /api/ui/ack, because a window
        closed a moment ago still counts until its stream fails."""
        if self.http.ui_clients > 0:
            self._ui_ack.clear()
            self.bus.publish("ui_show", {"view": view if view in VIEWS_OK else None, "t": time.time()})
            if self._ui_ack.wait(self.UI_ACK_WAIT_S):
                return True, "app window shown" + (" (%s)" % view if view in VIEWS_OK else "")
        return self._window_opener(self.http.start_url(view))

    def _fill(self, body, source):
        why = self._gate_refusal()
        if why:
            if source == "hotkey":
                self.fills.notifier("InkVault — not filled", why)
            return False, why
        if body.get("resume") or (source == "hotkey" and self.fills.can_resume()):
            return self.fills.start(source=source, resume=True)    # the next press continues a waiting sign-in
        try:
            delay = float(body.get("delay", 0))
        except (TypeError, ValueError):
            return False, "delay must be a number"
        if not 0 <= delay <= 10:
            return False, "delay must be 0..10 s"
        return self.fills.start(delay=delay, source=source)

    def _press(self, body):
        if not self.board:
            return False, "no mock device (real device: press the button on the board)"
        try:
            self.board.press(str(body.get("button", "")).lower())
        except ValueError as e:
            return False, str(e)
        return True, "pressed"

    def api_post(self, path, body):
        """HTTP POST from the UI -> (status code, json)."""
        if path == "/api/fill":
            ok, msg = self._fill(body, "app")
        elif path == "/api/flow/stop":
            ok, msg = self.fills.stop()
        elif path == "/api/doctor":
            self.health.refresh_async()
            ok, msg = True, "checking"
        elif path == "/api/llm":
            ok, msg = self.health.llm(str(body.get("action", "")), str(body.get("model", "1.7b")))
        elif path == "/api/mock/press":
            ok, msg = self._press(body)
        elif path.startswith("/api/op/") and path[8:] in OP_KINDS:
            ok, msg = self._op(path[8:], body)
        elif path == "/api/settings":
            if any(k not in USER_SETTINGS for k in body):
                return 400, {"ok": False, "error": "unknown setting"}
            ok, msg = self.settings.update(body)
        elif path == "/api/device/remember":
            ok, msg = self.remember_device(replace=body.get("replace") is True)
        elif path == "/api/device/forget":
            # no trust on first use after a forget: the owner sets the device up again by hand
            ok, msg = self.settings.update({"device_uid": None, "device_tofu": False})
            msg = "forgotten: the app is locked until you set up a device again" if ok else msg
        elif path == "/api/ui/ack":                   # an open app window answered a ui_show
            self._ui_ack.set()
            ok, msg = True, "ok"
        elif path == "/api/page/note":
            ok, msg = self.host_page.set_note(body.get("text", ""))
        elif path == "/api/clock/sync":
            ok, msg = self.clock.sync_now()
        elif path == "/api/demo-page":
            ok, msg = open_demo_page()
        elif path == "/api/device":
            connect = bool(body.get("connect", True))
            now = self.devices.release(not connect)
            ok, msg = True, ("connecting" if connect else "disconnected") if now else \
                "the device is busy: %s when the current operation ends" % ("connecting" if connect else "disconnecting")
        else:
            return 404, {"ok": False, "error": "not found"}
        return (200 if ok else 409), {"ok": ok, "message": msg}

    def remember_device(self, replace=False):
        """Make the connected InkVault this app's device. Replacing another remembered one needs replace=True
        (the UI's second click, or the explicit `ctl remember`)."""
        d = self.devices.state()
        if not d["connected"] or not d.get("uid"):
            return False, "no device connected"
        mine = self.settings.get("device_uid")
        if mine == d["uid"]:
            return True, "already this app's device"
        if mine and not replace:
            return False, "another InkVault (%s) is set up: confirm to use this one instead" % _tail(mine)
        ok, msg = self.settings.update({"device_uid": d["uid"]})
        if ok:
            self.bus.publish("log", {"msg": "this InkVault (%s) is now the app's device" % _tail(d["uid"])})
        return ok, "remembered" if ok else msg

    def _op(self, kind, body):
        if kind in GATED_OPS:
            why = self._gate_refusal()
            if why:
                return False, why
        if kind == "pair":                                   # only the owner's device (or before setup)
            g = self.gate()
            if g["state"] in ("other_device", "no_device", "not_genuine"):
                return False, g["text"]
        return self.ops.start(kind, body)

    def ctl(self, req):
        """Control socket command -> json."""
        cmd = req.get("cmd")
        if cmd == "status":
            return {"ok": True, **self.snapshot()}
        if cmd == "fill":
            ok, msg = self._fill(req, "hotkey")
        elif cmd == "stop":
            ok, msg = self.fills.stop()
        elif cmd == "resume":
            ok, msg = self._fill({"resume": True}, "hotkey")           # through the app gate
        elif cmd == "open":
            ok, msg = self.open_ui(req.get("view"))
        elif cmd == "url":
            ok, msg = True, self.http.start_url()
        elif cmd == "doctor":
            return {"ok": True, "doctor": self.health.refresh()}
        elif cmd == "llm":
            ok, msg = self.health.llm(str(req.get("action", "")), str(req.get("model", "1.7b")))
        elif cmd == "press":
            ok, msg = self._press(req)
        elif cmd == "plug":
            if not self.board:
                return {"ok": False, "error": "plug/unplug is for the mock device only"}
            self.board.present = bool(req.get("present", True))
            self.devices.kick()
            ok, msg = True, "mock device %s" % ("plugged in" if self.board.present else "unplugged")
        elif cmd == "op":
            ok, msg = self._op(str(req.get("kind")), req.get("body") or {})
        elif cmd == "remember":
            ok, msg = self.remember_device(replace=True)
        elif cmd == "note":                                      # the status page's note ("" clears it)
            ok, msg = self.host_page.set_note(req.get("text", ""))
        elif cmd in ("connect", "disconnect"):
            now = self.devices.release(cmd == "disconnect")
            ok, msg = True, (cmd + "ed") if now else "the device is busy: %s when the current operation ends" % cmd
        elif cmd == "unlock":
            if not self.board:
                return {"ok": False, "error": "unlock with the PIN on the device"}
            self.board.unlock()
            self.devices.kick()
            ok, msg = True, "mock device unlocked"
        elif cmd == "quit":
            threading.Thread(target=self.stop, daemon=True).start()
            ok, msg = True, "stopping"
        else:
            return {"ok": False, "error": "unknown command %r" % cmd}
        return {"ok": ok, "message": msg} if ok else {"ok": False, "error": msg}


def run(args):
    app = App(mock=args.mock, mock_approve=args.mock_approve, port=args.port,
              device_port=args.device, fill_mode=args.fill, llm=not args.no_llm,
              verbose=args.verbose, flows=not args.single_page, pin_off_declared=args.pin_off,
              auto_open=not args.no_auto_open, follow_tz=True)

    def bye(*_):
        threading.Thread(target=app.stop, daemon=True).start()
    signal.signal(signal.SIGTERM, bye)
    signal.signal(signal.SIGINT, bye)
    app.start()
    print("inkvaultd on http://127.0.0.1:%d/ — control socket %s" % (app.http.port, app.ctl_server.path),
          flush=True)
    model = args.llm_model or (app.settings.get("model") if app.settings.get("model_autostart") else None)
    if model and model != "off" and not args.no_llm:
        app.health.llm("start", model)
    if args.open:
        ok, msg = app.open_ui()
        print(msg, flush=True)
    if args.verbose:
        threading.Thread(target=_echo, args=(app,), daemon=True).start()
    app.wait()


def _echo(app):
    after = 0
    while not app.stopping:
        for ev in app.bus.wait(after, 5):
            after = ev["id"]
            d = ev["data"]
            text = d.get("msg") or d.get("line") or d.get("message")
            if ev["type"] in ("log", "mock_screen", "fill_result") and text:
                print("[%s] %s" % (ev["type"], text), flush=True)
