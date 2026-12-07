"""Multi-step sign-in flows: identifier -> password -> 2FA -> trust page -> signed in.

    FlowRunner(device, options).run() -> FlowResult
    run_flow(device, options=None)     -> FlowResult        (hotkey path of the daemon, `do`)

    START -> PERCEIVE -> step kind -> FILL (device confirms) -> SUBMIT -> WAIT FOR CHANGE -> PERCEIVE ...
                                   -> WAIT FOR THE OWNER (trust / account picker / method / push), <= 60 s
                                   -> STOP + plain words (captcha, consent, SMS code, question, error, ...)
                                   -> HANDOVER (password expired -> change-password fill)
                                   -> DONE (signed in)

Rules:
- A flow is bound to the window it started in; any error, re-ask or refusal ends the flow and a
  secret is never retried; a new host without a matching entry is refused by the device (each
  page is its own fill) and ends the flow; one entry for the whole flow needs the flow grant.
- Budgets: <= 6 pages, <= 3 secret steps, 120 s per flow, <= 60 s per wait for the owner, and ONE
  attempt per secret type (a second password request - an error or a hostile "enter it again" page -
  stops the flow; a real one needs a fresh start and a fresh confirmation on the device).
- The domain is read again on every step. A new host is reported in plain words; every fill is still a
  normal fill, so the device checks the entry binding and the look-alike rule for that host.
- The agent never clicks. Where a click is needed it waits for the owner and says so.
- Pages are told apart by a signature (fields, heading, alerts), so single-page apps that keep the URL
  work too.
- Device: by default one confirmation per page (FILL_BEGIN). With the device's "flow grant" the runner
  asks once (GrantStrategy below) - the rest of the code stays the same.
"""
import threading
import time
from dataclasses import dataclass, field
from typing import List, Optional

from . import fill as fillmod
from . import planner, rules, steps
from .perceive import PerceptionError, perceive

MAX_PAGES = 6
MAX_SECRET_STEPS = 3
FLOW_TTL_S = 120.0
USER_WAIT_S = 60.0
CHANGE_WAIT_S = 15.0
POLL_S = 0.3
FIRST_SETTLE_S = 3.0          # the hotkey right after a navigation - wait (bounded) for a settled page
SECRET_TYPES = {"password", "current_password", "totp"}


@dataclass
class StepRecord:
    kind: str
    domain: Optional[str]
    action: str                     # filled | waited | stopped | done | handover | skipped
    note: str = ""
    typed: List[str] = field(default_factory=list)


@dataclass
class FlowResult:
    status: str                     # done | confirm_on_device | waiting | stopped | blocked | refused | no_entry | wrong_layout | error | timeout | handover
    message: str
    steps: List[StepRecord] = field(default_factory=list)
    confirmations: int = 0
    domains: List[str] = field(default_factory=list)
    grant: str = ""                 # confirmation mode: one per sign-in / per page (see grant_mode)
    expires_days: Optional[int] = None  # the entry used expires in N days (< 0 = expired), None = no date

    def __post_init__(self):
        from .redact import mask_pan
        self.message = mask_pan(self.message)              # no card number in results

    @property
    def ok(self):
        return self.status in ("done", "confirm_on_device")


class PerPageGrant:
    """Today: every fill page is its own FILL_BEGIN (one hold on the device per page)."""

    def fill(self, device, fs, options):
        return fillmod.run_fill(device, options=dict(options, fieldset=fs))


LOGIN_KIT_TYPES = ("username", "email", "password", "current_password", "totp")


class FlowGrant:
    """Flow grant (device option FLOW): ONE confirmation for the whole sign-in. The first sign-in page opens a
    grant for the login kit (the fields seen + password + 2FA code); every page is then announced with
    FillSession.step() (same exact host, each field once, max pages, TTL - all checked by the device)
    and typed with the same guarded loop as a normal fill. Anything the grant does not cover (another
    host, a field asked again, a form, the option off in this firmware) falls back to a normal
    per-page fill - a new confirmation on the device."""

    def __init__(self):
        self.session = None
        self.device = None             # the device object the session belongs to
        self.domain = None
        self.kit = []
        self.used = set()
        self.unsupported = False

    def close(self):
        if self.session is not None and not getattr(self.session, "ended", False):
            try:
                self.session.end()
            except Exception:                  # noqa: BLE001 - ending twice / device gone
                pass
        self.session = None

    def _start(self, device, public, fs):
        from .link import LinkError, Refused, wire
        page = [f["type"] for f in public["fields"] if f["type"] in LOGIN_KIT_TYPES]
        kit = []
        for t in page + ["password", "totp"]:
            if t not in kit and not (t == "password" and "current_password" in kit):
                kit.append(t)
        for attempt in (kit, [t for t in kit if t != "totp"]):
            plan = dict(public, page=dict(public["page"], kind="login"), submit="enter",
                        fields=[{"id": "k%d" % i, "type": t, "after": "none"} for i, t in enumerate(attempt)])
            try:
                self.session = device.fill_begin(plan, flow={"max_steps": min(5, MAX_PAGES), "ttl_s": 120})
                self.device = device
                self.kit, self.used, self.domain = list(attempt), set(), public["app"].get("domain")
                return None
            except Refused as e:
                if e.reason == wire.REASON_NO_ENTRY and "totp" in attempt:
                    continue                   # the entry has no 2FA secret: a kit without the code
                status = {wire.REASON_PHISHING: "blocked", wire.REASON_NO_ENTRY: "no_entry"}.get(e.reason, "refused")
                msg = {"blocked": "Blocked by the device: this page looks like another site. Nothing was typed.",
                       "no_entry": "The device has no entry for %s. Nothing was typed." % public["app"].get("domain"),
                       }.get(status, "Not filled: %s." % e)
                return fillmod.FillResult(status, msg, public, reason=e.reason, hold=status == "refused")
            except TypeError:                  # a fill_begin wrapper without flow=: one fill per page
                self.unsupported = True
                return "fallback"
            except (LinkError, ValueError) as e:
                if isinstance(e, LinkError) and e.status == wire.VALUE or "flow" in str(e).lower():
                    self.unsupported = True    # firmware built without FLOW: one fill per page
                    return "fallback"
                return fillmod.FillResult("error", "Device error: %s." % e, public)
        return fillmod.FillResult("no_entry", "The device has no entry for %s. Nothing was typed."
                                  % public["app"].get("domain"), public)

    def fill(self, device, fs, options):
        from .link import LinkError, Refused
        if self.device is not None and device is not self.device:
            # a resume after a USB replug gets a NEW device object; the old grant died with the
            # old connection - forget it (and the old firmware's answer) and ask for a fresh confirmation.
            self.close()
            self.device, self.unsupported = None, False
        if self.unsupported:
            return PerPageGrant().fill(device, fs, options)
        try:
            plan = planner.build_plan(fs, llm=fillmod._llm_from_options(options),
                                      known_titles=options.get("known_titles") or ())
            public = planner.public(plan)
            planner.validate(public)
        except planner.NotAllowed as e:
            return fillmod.FillResult("not_allowed", "Not filled: %s." % e)
        except planner.PlanningError as e:
            return fillmod.FillResult("no_fields", "Nothing to fill here: %s." % e)
        kind = public["page"]["kind"]
        if kind not in ("login", "totp") or any(f["type"] not in LOGIN_KIT_TYPES for f in public["fields"]):
            self.close()
            return PerPageGrant().fill(device, fs, options)
        if fs.window.get("active") is False:
            return fillmod.FillResult("not_active", fillmod.not_active_message(fs, "then start again"), public)
        layout_msg = fillmod.layout_problem(device)
        if layout_msg:                         # before every page: no step / no new grant, nothing typed
            return fillmod.FillResult("wrong_layout", layout_msg, public)
        new_grant = False
        if self.session is None or getattr(self.session, "ended", False) or public["app"].get("domain") != self.domain:
            self.close()
            r = self._start(device, public, fs)
            if r == "fallback":
                return PerPageGrant().fill(device, fs, options)
            if r is not None:
                return r
            new_grant = True
        # map the page's fields onto the kit (each kit field once per grant)
        indices, free = [], [i for i in range(len(self.kit)) if i not in self.used]
        for f in public["fields"]:
            i = next((k for k in free if self.kit[k] == f["type"]), None)
            if i is None:                      # not in the kit (or used): a fresh confirmation
                self.close()
                return PerPageGrant().fill(device, fs, options)
            indices.append(i)
            free.remove(i)
        try:
            self.session.step(public["app"].get("domain"), kind, indices)
        except Refused:                        # the device wants a new confirmation (reason 6)
            self.close()
            return PerPageGrant().fill(device, fs, options)
        except (LinkError, OSError) as e:      # timeout / port gone - never leave the grant open
            self.close()
            return fillmod.FillResult("error", "Device error: %s." % e, public, hold=new_grant)
        timing = dict(public.get("timing_ms", {}))
        out = options.get("out") or (lambda s: None)
        try:
            early, typed, skipped, submitted = fillmod.type_page(self.session, fs, public, indices, timing, out)
        except (LinkError, OSError) as e:      # close the grant on any device / port error
            self.close()
            return fillmod.FillResult("error", "Device error while typing: %s." % e, public, hold=new_grant)
        self.used |= {indices[k] for k, f in enumerate(public["fields"]) if f["id"] in typed}
        if early is not None:
            self.close()
            early.hold = new_grant
            return early
        if not typed:                          # never "done" when nothing was typed
            self.close()
            return fillmod.FillResult("error", "Nothing was typed on %s (%s)." % (
                public["app"].get("domain"), ", ".join(skipped) or "no field"), public, typed, skipped,
                timing_ms=timing, hold=new_grant)
        site = public["app"].get("domain")
        msg = "Filled %d field%s on %s (sign-in step, one confirmation for the whole sign-in)." % (
            len(typed), "" if len(typed) == 1 else "s", site)
        pending = public.get("submit") == "enter" and not submitted
        msg += " Submitted." if submitted else (" Press Enter to continue." if pending else "")
        days = fillmod.entry_expiry(self.session)
        return fillmod.FillResult("done", msg, public, typed, skipped, timing_ms=timing,
                                  submit_pending=pending, hold=new_grant, expires_days=days)


def grant_strategy(device, options=None):
    """One confirmation per sign-in when the link library has the flow grant (and the option is
    not switched off); a firmware without FLOW answers the first flow request with a value error and
    the grant falls back to one confirmation per page by itself."""
    if (options or {}).get("flow_grant", True) is False:
        return PerPageGrant()
    if not _accepts_flow(device):
        return PerPageGrant()
    caps = device_caps(device)
    if caps and not caps.get("flow_grant") and any(caps.values()):
        return PerPageGrant()              # a build that reports its options and has no FLOW: no probe
    return FlowGrant()                     # FLOW reported, or old firmware (caps unknown): probe once


def _accepts_flow(device):
    """True when device.fill_begin can take flow=... - a parameter named flow or a **kwargs pass-through
    (test harnesses and the app wrap fill_begin to watch the hold)."""
    import inspect
    try:
        params = inspect.signature(device.fill_begin).parameters.values()
    except (AttributeError, TypeError, ValueError):
        return False
    return any(p.name == "flow" or p.kind is p.VAR_KEYWORD for p in params)


def device_caps(device):
    """GET_INFO build options ({"flow_grant": bool, ...}) or {} when the device cannot tell."""
    try:
        caps = (device.info() or {}).get("caps")
    except Exception:                      # noqa: BLE001 - locked / busy / old library: unknown
        return {}
    return dict(caps) if isinstance(caps, dict) else {}


def grant_mode(grant):
    """Words for logs and tests: which confirmation mode this flow uses."""
    if isinstance(grant, FlowGrant):
        return "per page (firmware without flow grant)" if grant.unsupported else "one confirmation per sign-in"
    return "one confirmation per page"


class FlowRunner:
    def __init__(self, device, options=None, perceive_fn=None, clock=time.monotonic, sleep=time.sleep):
        self.device = device
        self.options = dict(options or {})
        from .redact import masked_out
        self.out = masked_out(self.options.get("out"))
        self.options["out"] = self.out
        # settle=False: the flow polls anyway, no extra "not laid out yet" waits per poll
        self.perceive = perceive_fn or (lambda: perceive(source="atspi", app_filter=self.options.get("app"),
                                                         settle=False))
        self.clock, self.sleep = clock, sleep
        self.grant = grant_strategy(device, self.options)
        self.used_types = set()
        self.secret_steps = 0
        self.records = []
        self.domains = []
        self.confirmations = 0
        self.pages = 0
        self.window = None                 # (pid, frame index) of the first page: the flow's window
        self.expires_days = None           # from the device, for the final message only
        self.deadline = None
        self._stop = threading.Event()
        self.on_event = self.options.get("on_event")

    # -- hooks for the daemon / app ---------------------------------------------------------

    def emit(self, event, **data):
        """on_event(event, data): page / filling / filled / waiting / end. Field TYPES only, never values."""
        if self.on_event:
            try:
                from .redact import mask_any
                self.on_event(event, mask_any(data))
            except Exception:                  # noqa: BLE001 - a UI hook must never break a fill
                pass

    def stop(self):
        """Ask the flow to stop (thread-safe). It ends at the next poll or right after the current fill;
        a fill already on the device ends on the device (B1 / FILL_END). A Stop is never forgotten by
        run() / resume(): only arm() clears it."""
        self._stop.set()

    def rebind(self, device):
        """The app's resume after a USB re-plug: a NEW device object. End the old grant (errors ignored: the old
        connection is gone), bind the new device and choose a fresh grant for it, so the next page asks the owner
        again on that device. Records, domains, used secrets, the window and the deadline stay."""
        try:
            self._close_grant()
        except Exception:                      # noqa: BLE001 - the old link is dead
            pass
        self.device = device
        self.grant = grant_strategy(device, self.options)

    def arm(self):
        """A new start / resume was asked by the owner: forget an earlier Stop. The caller (the app's
        FlowJob.arm) calls this BEFORE waiting for the device lock, so a Stop pressed while waiting wins."""
        self._stop.clear()

    @property
    def stopped(self):
        return self._stop.is_set()

    def resume(self, fs=None):
        """Continue the same sign-in (next hotkey press / app "Resume"): same window, same deadline
        (the rest of the 120 s), the secrets already used stay used."""
        return self.run(fs, resume=True)

    # -- helpers ---------------------------------------------------------------------------

    def _close_grant(self):
        if hasattr(self.grant, "close"):
            self.grant.close()

    def _read(self):
        from .redact import scrub_fieldset
        try:
            return scrub_fieldset(self.perceive())
        except PerceptionError:
            return None

    @staticmethod
    def settled(fs):
        """A page the flow may act on: loaded, with a document and a domain (browser), and an
        accessibility tree that matches the window (no "stale" warning). Navigation states in between
        (no document yet, title lagging behind, busy) are not pages (seen in a real Firefox)."""
        if fs is None or fs.busy:
            return False
        if any("stale" in w or "without an accessible document" in w for w in fs.warnings):
            return False
        if fs.app_kind == "browser" and not fs.domain:
            return False
        return True

    def first_read(self, wait_s=None):
        """The first page of a hotkey press: a settled page whose signature is the same on two reads in a
        row (a slow page may still be laying out its form). Bounded: after wait_s the last read is used."""
        end = self.clock() + (FIRST_SETTLE_S if wait_s is None else wait_s)
        fs, last_sig = self._read(), None
        while True:
            if self.settled(fs):
                sig = steps.signature(fs)
                if sig == last_sig:
                    return fs
                last_sig = sig
            else:
                last_sig = None
            if self.clock() >= end or self.stopped:
                return fs
            self.sleep(POLL_S)
            fs = self._read() or fs

    def wait_change(self, sig, timeout):
        """Poll until a settled page with a signature other than `sig` is seen twice in a row."""
        end = min(self.clock() + timeout, self.deadline)
        candidate = None
        while self.clock() < end:
            if self.stopped:
                return None
            self.sleep(POLL_S)
            fs = self._read()
            if not self.settled(fs):
                candidate = None
                continue
            new = steps.signature(fs)
            if new == sig:
                candidate = None
                continue
            if candidate == new:
                return fs
            candidate = new
        return None

    def _note_expiry(self, res):
        d = getattr(res, "expires_days", None)
        if d is not None and (self.expires_days is None or d < self.expires_days):
            self.expires_days = d

    def _site(self, fs):
        return fs.domain or fs.app_name or "this window"

    def _result(self, status, message):
        if hasattr(self.grant, "close"):
            self.grant.close()                 # FILL_END for an open flow grant
        if self.stopped and status not in ("done",):
            status, message = "stopped", "Stopped by you."
        if status in ("done", "confirm_on_device") and self.expires_days is not None:
            note = fillmod.expiry_note(self.expires_days)
            if note and "expire" not in message:
                message += note
        mode = grant_mode(self.grant)
        self.emit("end", status=status, message=message, confirmations=self.confirmations,
                  pages=self.pages, domains=list(self.domains), grant=mode)
        return FlowResult(status, message, self.records, self.confirmations, self.domains, mode,
                          self.expires_days)

    # -- the state machine -------------------------------------------------------------------

    def run(self, fs=None, resume=False):
        if not resume or self.deadline is None:
            self.deadline = self.clock() + float(self.options.get("ttl_s", FLOW_TTL_S))
        # no self._stop.clear() here - a Stop that lands before run() starts must still stop it
        fs = fs or self.first_read()
        if fs is None:
            return self._result("error", "Could not read the window. " + fillmod.MANUAL_HINT)
        while True:
            if self.stopped:
                return self._result("stopped", "Stopped by you.")
            if self.clock() >= self.deadline:
                return self._result("timeout", "The sign-in took longer than %d s — stopped." % FLOW_TTL_S)
            self.pages += 1
            pages = self.pages
            if pages > MAX_PAGES:
                return self._result("stopped", "More than %d pages — stopped; continue yourself." % MAX_PAGES)
            site = self._site(fs)
            # the flow is bound to the window it started in (also across resume()).
            win = (fs.window.get("pid"), fs.window.get("frame_index"))
            if self.window is None:
                self.window = win
            elif win != self.window:
                self.records.append(StepRecord("unknown", fs.domain, "stopped", "another window"))
                return self._result("stopped", "The sign-in continued in another window — stopped; "
                                    "press the hotkey there to start again.")
            if fs.domain and (not self.domains or self.domains[-1] != fs.domain):
                if self.domains:
                    self.out("sign-in moved: %s -> %s" % (self.domains[-1], fs.domain))
                self.domains.append(fs.domain)
            guesses = rules.classify(fs) if fs.fields else []
            kind, why = steps.step_kind(fs, guesses)
            self.out("step %d on %s: %s (%s)" % (pages, site, kind, why))
            self.emit("page", n=pages, kind=kind, site=site, domain=fs.domain, why=why)
            sig = steps.signature(fs)

            if kind == "signed_in":
                self.records.append(StepRecord(kind, fs.domain, "done"))
                return self._result("done", steps.message(kind, site))

            if kind in steps.FILL_KINDS:
                wanted = {g.type for g in guesses if g.type in SECRET_TYPES}
                again = wanted & self.used_types
                if again:
                    self.records.append(StepRecord(kind, fs.domain, "stopped", "asked again"))
                    return self._result("stopped", "%s asks for the %s again — not retyping it. If the site "
                                        "really needs it, start the sign-in again." % (site, ", ".join(sorted(again))))
                if wanted:
                    self.secret_steps += 1
                    if self.secret_steps > MAX_SECRET_STEPS:
                        return self._result("stopped", "More than %d secret steps — stopped." % MAX_SECRET_STEPS)
                self.emit("filling", kind=kind, domain=fs.domain,
                          types=[g.type for g in guesses if g.type and g.type != "other"])
                res = self.grant.fill(self.device, fs, self.options)
                self._note_expiry(res)
                # a hold happened only if the device asked the owner (allowed or refused by the owner)
                hold = getattr(res, "hold", None)
                if hold is None:
                    hold = res.status in ("done", "refused") or (res.status == "error" and res.typed)
                self.confirmations += 1 if hold else 0
                rec = StepRecord(kind, fs.domain, "filled" if res.ok else "stopped", res.message, list(res.typed))
                self.records.append(rec)
                if not res.ok:
                    return self._result(res.status, res.message)
                self.used_types |= wanted
                self.emit("filled", kind=kind, domain=fs.domain, typed=len(res.typed),
                          submitted=not res.submit_pending)
                if self.stopped:
                    return self._result("stopped", "Stopped by you.")
                if res.submit_pending:
                    self.out("waiting for Enter")
                    nxt = self.wait_change(sig, USER_WAIT_S)
                    if nxt is None:
                        return self._result("waiting", res.message)
                else:
                    nxt = self.wait_change(sig, CHANGE_WAIT_S)
                    if nxt is None:
                        return self._result("stopped", "%s: the page did not change after the submit — "
                                            "continue yourself." % site)
                fs = nxt
                continue

            if kind in steps.WAIT_KINDS:
                msg = steps.message(kind, site, why)
                self.out(msg)
                self.records.append(StepRecord(kind, fs.domain, "waited", msg))
                self.emit("waiting", kind=kind, site=site, message=msg,
                          timeout_s=CHANGE_WAIT_S if kind == "interstitial" else USER_WAIT_S)
                nxt = self.wait_change(sig, CHANGE_WAIT_S if kind == "interstitial" else USER_WAIT_S)
                if nxt is None:
                    return self._result("waiting" if kind != "interstitial" else "timeout",
                                        msg + " (stopped waiting after %d s)" % USER_WAIT_S)
                fs = nxt
                continue

            if kind == "password_expired":
                if any(g.type == "new_password" for g in guesses):
                    # the change-password form - its own fill and its own confirmation (never
                    # part of a sign-in grant); the device then asks whether the site accepted it.
                    self.emit("filling", kind="change_password", domain=fs.domain,
                              types=[g.type for g in guesses if g.type and g.type != "other"])
                    self._close_grant()            # no second FILL_BEGIN while the grant is open
                    res = PerPageGrant().fill(self.device, fs, self.options)
                    self._note_expiry(res)
                    if res.status in ("done", "confirm_on_device", "refused") or res.typed:
                        self.confirmations += 1
                    self.records.append(StepRecord("change_password", fs.domain,
                                                   "filled" if res.ok else "stopped", res.message, list(res.typed)))
                    return self._result(res.status, res.message)
                msg = ("The password on %s has expired — open the change-password form yourself; I fill it "
                       "with a new password from the device (its own confirmation)." % site)
                self.out(msg)
                self.records.append(StepRecord(kind, fs.domain, "waited", msg))
                self.emit("waiting", kind=kind, site=site, message=msg, timeout_s=USER_WAIT_S)
                nxt = self.wait_change(sig, USER_WAIT_S)
                if nxt is None:
                    return self._result("handover", msg)
                fs = nxt
                continue

            if kind == "unknown" and pages == 1 and fs.fields:
                # Not a sign-in at all (checkout / identity form, a single settings form): the hotkey
                # means "fill this page" - one normal fill with its own confirmation, then the end.
                # Only on the FIRST page: an unknown step inside a sign-in still stops.
                self.emit("filling", kind="form", domain=fs.domain,
                          types=[g.type for g in guesses if g.type and g.type != "other"])
                self._close_grant()
                res = PerPageGrant().fill(self.device, fs, self.options)
                self._note_expiry(res)
                hold = getattr(res, "hold", None)
                if hold is None:
                    hold = res.status in ("done", "confirm_on_device", "refused") or bool(res.typed)
                self.confirmations += 1 if hold else 0
                self.records.append(StepRecord("form", fs.domain, "filled" if res.ok else "stopped",
                                               res.message, list(res.typed)))
                return self._result(res.status, res.message)

            msg = steps.message(kind, site, why)            # STOP kinds
            self.records.append(StepRecord(kind, fs.domain, "stopped", msg))
            return self._result("stopped", msg)


def run_flow(device, *, options=None, fieldset=None):
    """Library entry for the daemon (hotkey) and intent commands: one call runs until signed in or
    until the owner is needed; returns a FlowResult with one record per page."""
    return FlowRunner(device, options).run(fieldset)
