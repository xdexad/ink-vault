"""Hotkey / UI → one fill with the daemon's open device.

The pipeline itself (perceive → plan → device → type) is the host agent's
`inkvault_agent.fill.run_fill()`. `stub_run_fill` sends a fixed demo plan instead; it exists to
test the daemon without the screen-reading part and is only allowed with the mock device.
"""
import html
import shutil
import subprocess
import threading
import time
from types import SimpleNamespace

from .devicemgr import NotConnected

# Fixed plan for the stub: the DevHub demo login (same as link/examples/login_devhub.json).
STUB_PLAN = {
    "v": 1,
    "app": {"kind": "browser", "name": "Firefox", "url": "https://devhub.localhost/login",
            "domain": "devhub.localhost"},
    "page": {"kind": "login", "looks_like": "DevHub", "phishing": {"risk": "low"}},
    "profile": None,
    "fields": [
        {"id": "user", "type": "username", "label": "Username", "after": "tab"},
        {"id": "pass", "type": "password", "label": "Password", "after": "enter"},
    ],
}


def stub_run_fill(device, *, delay=0, options=None):
    """Same contract as inkvault_agent.fill.run_fill, without perception."""
    from inkvault_agent.link import LinkError, Refused, wire
    if delay:
        time.sleep(delay)
    plan = STUB_PLAN
    try:
        fs = device.fill_begin(plan)
    except Refused as e:
        status = {wire.REASON_PHISHING: "blocked", wire.REASON_NO_ENTRY: "no_entry"}.get(e.reason, "refused")
        return _result(status, "Not filled: %s." % e, plan, reason=e.reason)
    except LinkError as e:
        return _result("error", "Device error: %s." % e, plan)
    typed = []
    try:
        for i, f in enumerate(plan["fields"]):
            if fs.type_field(i):
                typed.append(f["id"])
    finally:
        fs.end()
    return _result("done", "Filled %d fields on devhub.localhost (stub plan)." % len(typed), plan, typed=typed)


def _result(status, message, plan, typed=(), skipped=(), reason=0):
    return SimpleNamespace(status=status, message=message, plan=plan, typed=list(typed),
                           skipped=list(skipped), reason=reason, timing_ms={})


def load_agent():
    """(run_fill, doctor) of the host agent, or (None, None) if it cannot be imported here."""
    try:
        from inkvault_agent.fill import doctor, run_fill
        return run_fill, doctor
    except Exception:
        return None, None


def summary(res, started):
    """What the UI and the history keep: no values, no labels typed by the user."""
    plan = res.plan or {}
    app = plan.get("app") or {}
    page = plan.get("page") or {}
    return {
        "time": started,
        "status": res.status,
        "message": res.message,
        "domain": app.get("domain") or app.get("name"),
        "kind": page.get("kind"),
        "fields": [f.get("type") for f in plan.get("fields", [])],
        "typed": len(res.typed or ()),
        "skipped": len(res.skipped or ()),
        "reason": res.reason,
        "submit_pending": bool(getattr(res, "submit_pending", False)),
        "timing_ms": dict(res.timing_ms or {}),
    }


def plain(text, limit):
    """Notification servers may render body markup: escape it, drop control characters, cut the
    length. The text can come from a web page (domain, field labels)."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(text))
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return html.escape(text, quote=False)


def _gv(s):
    """A GVariant string literal for `gdbus call` (otherwise it may parse the text as a value)."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def notify(title, body):
    """Desktop notification; silently does nothing without a notification service."""
    title, body = plain(title, 60), plain(body, 200)
    try:
        if shutil.which("notify-send"):
            cmd = ["notify-send", "-a", "InkVault", "--", title, body]    # "--": a body never reads as an option
        elif shutil.which("gdbus"):
            cmd = ["gdbus", "call", "--session", "--dest", "org.freedesktop.Notifications",
                   "--object-path", "/org/freedesktop/Notifications",
                   "--method", "org.freedesktop.Notifications.Notify",
                   _gv("InkVault"), "0", "''", _gv(title), _gv(body), "[]", "{}", "6000"]
        else:
            return False
        from .window import desktop_env
        return subprocess.run(cmd, env=desktop_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=3).returncode == 0
    except Exception:
        return False


TITLES = {"done": "Filled", "dry_run": "Plan ready", "refused": "Not filled", "blocked": "Blocked",
          "no_entry": "No entry", "no_fields": "Nothing to fill", "not_active": "Click into the window first",
          "error": "Fill failed", "cancelled": "Stopped", "wrong_layout": "Switch to the US layout"}
ENTER_HINT = "Press Enter to continue."


class FillRunner:
    """One fill or sign-in flow at a time, in its own thread.

    flows=True (default when the agent's flow engine is importable): the hotkey runs a multi-step sign-in
    (flowjob.py); otherwise one page per press (run_fill)."""

    def __init__(self, bus, devices, mode="agent", llm=True, notifier=notify, flows=True):
        self.bus, self.devices = bus, devices
        self.mode = mode
        self.llm = llm
        self.notifier = notifier
        self.history = []                 # newest last, at most 50 summaries
        self._running = False
        self._mu = threading.Lock()
        self._run_fill, _ = (stub_run_fill, None) if mode == "stub" else load_agent()
        from . import flowjob
        self._flowmod = flowjob.load_flow() if flows else None
        self.flow = None                  # the current / last FlowJob (resumable for its 120 s)
        self.last_flow_status = None

    @property
    def available(self):
        return self._run_fill is not None

    @property
    def running(self):
        return self._running

    @property
    def flows(self):
        return self._flowmod is not None

    def can_resume(self):
        return (not self._running and self.flow is not None and self.last_flow_status is not None
                and self.flow.resumable(self.last_flow_status))

    def start(self, delay=0, source="api", resume=False):
        """Returns (started, message). resume=True continues the last waiting sign-in."""
        if self._run_fill is None:
            return False, "the fill agent (inkvault_agent) is not available on this machine"
        if resume and not self.can_resume():
            return False, "nothing to resume (the sign-in ended or its 120 s are over)"
        with self._mu:
            if self._running:
                return False, "a fill is already running"
            self._running = True
        target = self._flow_job if self.flows else self._job
        threading.Thread(target=target, args=(delay, source, resume), name="fill", daemon=True).start()
        return True, "resumed" if resume else "fill started"

    def stop(self):
        if self._running and self.flows and self.flow is not None:
            self.flow.stop()
            return True, "stopping"
        if self._running and not self.flows:      # a one-page fill (--single-page / no flow engine)
            if self._one_phase == "waiting":
                self._one_stop.set()
                return True, "stopping"
            return False, ("the request is already on the device: press B1 there to refuse it "
                           "(once allowed, a one-page fill types only the fields it showed)")
        return False, "no fill is running"

    def _options(self):
        return {"llm": self.llm() if callable(self.llm) else self.llm,
                "known_titles": list(self.devices.known_titles),
                "out": lambda s: self.bus.publish("log", {"msg": str(s)})}

    def _finish(self, s, title, body):
        from .events import scrub
        s = scrub(s)                              # the summary's domain / message masked at the source too
        self.history.append(s)
        del self.history[:-50]
        self.bus.publish("fill_result", s)
        self.notifier("InkVault — " + title, body)

    _one_phase = None

    def _job(self, delay, source, resume=False):
        started = time.time()
        self._one_stop = threading.Event()
        self._one_phase = "waiting"
        self.bus.publish("fill_started", {"source": source, "delay": delay})
        options = self._options()

        def go(dev):
            # the delay is waited here so that Stop works until the request goes to the device (Stop used to be a
            # no-op for one-page fills); after that the device itself decides (B1 refuses)
            if delay and self._one_stop.wait(delay):
                return _result("cancelled", "Stopped by you. Nothing was typed.", None)
            if self._one_stop.is_set():
                return _result("cancelled", "Stopped by you. Nothing was typed.", None)
            self._one_phase = "device"
            return self._run_fill(dev, delay=0, options=options)
        try:
            try:
                res = self.devices.use("fill", go)
            except NotConnected as e:
                res = _result("error", "Device not connected: %s." % e, None)
            except Exception as e:    # never let the daemon die on an agent bug
                res = _result("error", "Fill failed: %s: %s." % (e.__class__.__name__, e), None)
            s = summary(res, started)
            s["source"] = source
            body = res.message
            if s["submit_pending"] and ENTER_HINT.lower() not in body.lower():
                body += " " + ENTER_HINT                     # the agent never presses Enter itself
            self._finish(s, TITLES.get(res.status, res.status), body)
        finally:
            self._one_phase = None
            self._running = False

    def _flow_job(self, delay, source, resume=False):
        from . import flowjob
        started = time.time()
        if not resume or self.flow is None:
            stub = flowjob.StubFlow() if self.mode == "stub" else None
            self.flow = flowjob.FlowJob(flowjob.runner_factory(self._flowmod, stub), self.bus)
        self.bus.publish("flow_started", {"source": source, "resume": bool(resume)})
        self.bus.publish("fill_started", {"source": source, "delay": delay, "flow": True})
        options = self._options()
        job = self.flow
        job.arm()                                # before waiting for the device: a Stop meanwhile counts

        def go(dev):
            if delay:
                job.sleep(delay)
            return job.run(dev, options, resume=resume)
        try:
            try:
                res = self.devices.use("fill", go)
            except NotConnected as e:
                res = _flow_error("Device not connected: %s." % e)
            except flowjob.FlowStopped:
                res = _flow_error("Stopped by you. Nothing was typed.", "cancelled")
            except Exception as e:
                res = _flow_error("Sign-in failed: %s: %s." % (e.__class__.__name__, e))
            self.last_flow_status = res.status
            s = flowjob.summary(res, job.started or started, source, job.resumable(res.status))
            self._finish(s, flowjob.TITLES.get(res.status, res.status), res.message)
        finally:
            self._running = False


def _flow_error(message, status="error"):
    return SimpleNamespace(status=status, message=message, steps=[], confirmations=0, domains=[])
