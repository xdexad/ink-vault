"""Multi-step sign-in flows (`inkvault_agent.flow.FlowRunner`) run by the daemon, with
progress for the app's flow panel.

Events on the bus (no values, no page text typed by the user):
    flow_started {source}
    flow_page    {n, site, kind}                       a page was recognised (from the runner's log line)
    flow_step    {n, kind, domain, action, note, typed, confirmations}   a page was handled
    flow_result  summary (see `summary`) — also kept in FillRunner.history

With the engine's hooks (flow.py: `options["on_event"]`, `runner.resume()`, `runner.stop()`) the job uses them;
with an older engine it falls back to: page events parsed from the runner's log line, Stop = our `sleep()`
raising FlowStopped, Resume = `run()` again on the same runner with the rest of the 120 s.
Either way a resumed flow keeps its runner, so its one-attempt-per-secret rule still holds; a fill that is
already on the device ends there (B1 / FILL_END).

`StubFlow` (mock only, `--fill stub`) runs the real FlowRunner over scripted Northwind Bank pages
(identifier → password → 2FA → trust page → signed in) with fills on the mock device.
"""
import re
import threading
import time

STEP_LINE = re.compile(r"^step (\d+) on (.+): ([a-z_]+) \(")
TITLES = {"done": "Signed in", "waiting": "Waiting for you", "stopped": "Stopped", "blocked": "Blocked",
          "refused": "Not filled", "no_entry": "No entry", "error": "Sign-in failed", "timeout": "Timed out",
          "handover": "Change the password", "cancelled": "Stopped by you",
          "wrong_layout": "Switch to the US layout"}
RESUMABLE = ("waiting",)


class FlowStopped(Exception):
    pass


def load_flow():
    try:
        from inkvault_agent import flow
        return flow
    except Exception:
        return None


class _Records(list):
    """The runner's step list; publishes every new step."""

    def __init__(self, on_append):
        super().__init__()
        self._on_append = on_append

    def append(self, rec):
        super().append(rec)
        self._on_append(len(self), rec)


def step_dict(n, rec):
    return {"n": n, "kind": rec.kind, "domain": rec.domain, "action": rec.action, "note": rec.note,
            "typed": len(rec.typed or ())}


def summary(res, started, source, resumable):
    steps = [step_dict(i + 1, r) for i, r in enumerate(res.steps)]
    typed_kinds = [s["kind"] for s in steps if s["action"] == "filled"]
    return {
        "time": started, "flow": True, "source": source,
        "status": "done" if res.status == "done" else res.status,
        "title": TITLES.get(res.status, res.status),
        "message": res.message,
        "domain": (res.domains[-1] if res.domains else None) or (steps[-1]["domain"] if steps else None),
        "domains": list(res.domains),
        "kind": "sign-in",
        "fields": typed_kinds,
        "typed": sum(s["typed"] for s in steps),
        "skipped": 0, "reason": 0, "submit_pending": False,
        "steps": steps,
        "confirmations": res.confirmations,
        "resumable": resumable,
        "timing_ms": {},
    }


class FlowJob:
    """One running (or resumable) sign-in flow."""

    def __init__(self, runner_factory, bus):
        self.bus = bus
        self.factory = runner_factory
        self.runner = None
        self.started = None
        self.stop_flag = threading.Event()

    def sleep(self, s):
        end = time.monotonic() + s
        while True:
            if self.stop_flag.is_set():
                raise FlowStopped()
            left = end - time.monotonic()
            if left <= 0:
                return
            time.sleep(min(left, 0.1))

    hooks = False                 # True when the engine calls options["on_event"]

    def out(self, line):
        line = str(line)
        self.bus.publish("log", {"msg": line})
        m = None if self.hooks else STEP_LINE.match(line)
        if m:
            self.bus.publish("flow_page", {"n": int(m.group(1)), "site": m.group(2), "kind": m.group(3)})

    def on_event(self, event, data):
        """FlowRunner hook (types only, never values)."""
        d = dict(data or {})
        if event == "page":
            self.bus.publish("flow_page", {"n": d.get("n"), "site": d.get("site"), "kind": d.get("kind")})
        elif event in ("filling", "waiting"):
            self.bus.publish("flow_" + event, {k: d.get(k) for k in ("kind", "domain", "site", "types", "message",
                                                                     "timeout_s") if k in d})

    def _on_step(self, n, rec):
        d = step_dict(n, rec)
        d["confirmations"] = getattr(self.runner, "confirmations", 0)
        self.bus.publish("flow_step", d)

    def stop(self):
        self.stop_flag.set()
        if self.runner is not None and hasattr(self.runner, "stop"):
            self.runner.stop()

    def arm(self):
        """A new start / resume was asked: forget an old Stop. Called BEFORE waiting for the device lock, so a
        Stop pressed while waiting is not lost. The engine's own flag is cleared only by its arm()
        (run() / resume() never clear it), so a resume after an earlier Stop does not stop at once."""
        self.stop_flag.clear()
        if self.runner is not None and hasattr(self.runner, "arm"):
            self.runner.arm()

    def _close_grant(self):
        """An open flow grant (device FILL session) is ended on any error, not only on normal results."""
        g = getattr(self.runner, "grant", None)
        if g is not None and hasattr(g, "close"):
            try:
                g.close()
            except Exception:
                pass

    def run(self, device, options, resume=False):
        """Runs the flow (or continues it) -> FlowResult-like object. The caller arms the job first."""
        if self.stop_flag.is_set():              # Stop pressed while this start waited for the device
            raise FlowStopped()
        opts = dict(options, out=self.out, on_event=self.on_event)
        if not resume or self.runner is None:
            self.started = time.time()
            self.runner = self.factory(device, opts, self.sleep)
            self.runner.records = _Records(self._on_step)
            self.hooks = hasattr(self.runner, "resume")     # the engine with on_event / resume / stop
        else:
            if device is not getattr(self.runner, "device", None):
                # the device was re-plugged while the sign-in waited. Its open flow grant belongs to the
                # old connection: end it, and let the engine start a fresh grant on the new one.
                self._close_grant()
                if hasattr(self.runner, "rebind"):
                    self.runner.rebind(device)          # drops the dead grant, keeps the one-try-per-secret records
                else:
                    self.runner.device = device
            if not hasattr(self.runner, "resume"):
                self.runner.options["ttl_s"] = max(1.0, 120.0 - (time.time() - self.started))
        try:
            if resume and hasattr(self.runner, "resume"):
                res = self.runner.resume()
            else:
                res = self.runner.run()
            if self.stop_flag.is_set():          # Stop arrived while the engine was finishing: end any open grant
                self._close_grant()
            return res
        except FlowStopped:
            self._close_grant()
            from types import SimpleNamespace
            r = self.runner
            return SimpleNamespace(status="cancelled", message="Stopped by you. Nothing more will be typed.",
                                   steps=list(r.records), confirmations=r.confirmations, domains=list(r.domains))
        except Exception:
            self._close_grant()
            raise

    def resumable(self, status):
        return status in RESUMABLE and self.started is not None and time.time() - self.started < 120.0


# -- mock: scripted pages ---------------------------------------------------------------------------

NW = "northwind-bank.localhost"


def _page(heading, fields=(), texts=(), alerts=(), buttons=()):
    from inkvault_agent.model import Field, FieldSet
    fl = []
    for i, (role, label) in enumerate(fields):
        fl.append(Field(id="f%d" % i, role=role, name=label, label=label,
                        input_type="password" if role == "password" else "text", path=[0, i]))
    return FieldSet(source="atspi", app_kind="browser", app_name="Firefox", domain=NW,
                    url="http://%s:8800/flow/%s" % (NW, heading.lower().replace(" ", "-")),
                    page_title="%s · Northwind Bank" % heading, window_title="Northwind Bank",
                    headings=[heading], texts=list(texts), alerts=list(alerts), buttons=list(buttons),
                    fields=fl, window={"pid": 1, "frame_index": 0, "active": True})


def stub_pages():
    return [
        _page("Sign in", [("text", "Customer ID")]),
        _page("Enter your password", [("password", "Password")]),
        _page("Two-step verification", [("text", "Verification code")],
              texts=["Enter the 6-digit code from your authenticator app."]),
        _page("Trust this browser?", texts=["Trust this browser? You will not need a code next time."],
              buttons=["Yes, trust", "Not now"]),
        _page("Welcome, demo.user", alerts=["You are signed in."], buttons=["Sign out"]),
    ]


class StubFlow:
    """Scripted browser: moves on after a fill, or after `owner_s` seconds on a page that waits for a
    click by the owner (trust page). Fills go to the (mock) device with a one-page plan."""

    def __init__(self, owner_s=2.0):
        self.pages = stub_pages()
        self.i = 0
        self.owner_s = owner_s
        self.since = time.monotonic()

    def perceive(self):
        from inkvault_agent import steps
        kind, _ = steps.step_kind(self.pages[self.i])
        if kind in steps.WAIT_KINDS and time.monotonic() - self.since >= self.owner_s and self.i + 1 < len(self.pages):
            self.i += 1
            self.since = time.monotonic()
        return self.pages[self.i]

    def fill(self, device, fs, options):
        from types import SimpleNamespace
        from inkvault_agent import rules
        from inkvault_agent.link import LinkError, Refused
        types = [g.type for g in rules.classify(fs) if g.type and g.type != "other"]
        plan = {"v": 1, "app": {"kind": "browser", "name": "Firefox", "url": fs.url, "domain": fs.domain},
                "page": {"kind": "totp" if types == ["totp"] else "login", "looks_like": "Northwind Bank",
                         "phishing": {"risk": "low"}}, "profile": None,
                "fields": [{"id": "f%d" % k, "type": t, "label": t, "after": "none"} for k, t in enumerate(types)]}
        try:
            session = device.fill_begin(plan)
        except Refused as e:
            return SimpleNamespace(status="refused", ok=False, message="Not filled: %s." % e, typed=[],
                                   submit_pending=False)
        except LinkError as e:
            return SimpleNamespace(status="error", ok=False, message="Device error: %s." % e, typed=[],
                                   submit_pending=False)
        typed = []
        try:
            for k in range(len(types)):
                if session.type_field(k):
                    typed.append("f%d" % k)
        finally:
            session.end()
        if self.i + 1 < len(self.pages):
            self.i += 1
            self.since = time.monotonic()
        return SimpleNamespace(status="done", ok=True, message="Filled %d field(s) on %s." % (len(typed), fs.domain),
                               typed=typed, submit_pending=False)


def runner_factory(flowmod, stub=None):
    def make(device, options, sleep):
        if stub is None:
            return flowmod.FlowRunner(device, options, sleep=sleep)
        r = flowmod.FlowRunner(device, options, perceive_fn=stub.perceive, sleep=sleep)
        r.grant = stub
        return r
    return make
