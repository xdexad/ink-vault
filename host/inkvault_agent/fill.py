"""One fill, start to end: perceive -> plan -> device asks the owner -> focus + type each field.

Entry points for the resident daemon (host/inkvault_app), which owns the open Device:

    result = run_fill(device, delay=0, options={"app": None, "llm": True})
    info = doctor()

The agent never sees a value: it focuses a field, then asks the device to type into it.
"""
import importlib
import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Optional

from . import planner
from .redact import mask_pan, masked_out, scrub_fieldset
from .perceive import (PerceptionError, field_char_count, field_status, focus, focus_probe,
                       focused_element, perceive, typed_char_count)

LLM_URL_DEFAULT = "http://127.0.0.1:8081"
WATCH_INTERVAL_S = 0.01     # focus polling while the device types
SETTLE_WAIT_S = 0.8         # after a field: wait for its characters to arrive (keyboard events lag the device)
SETTLE_POLL_S = 0.04


def settled_count(fs, fid, wait_s=None, poll_s=None, clock=time.monotonic, sleep=time.sleep):
    """Seen on the board (tallyra): the device had finished a 2-digit month, the agent moved on, and the keys landed
    after the focus left - the month stayed empty, the fill said done. Wait until the field holds characters
    and the count is stable for two reads. -> the count, 0 = still empty after wait_s, None = not readable."""
    wait_s = SETTLE_WAIT_S if wait_s is None else wait_s
    poll_s = SETTLE_POLL_S if poll_s is None else poll_s
    n = typed_char_count(fs, fid)
    if n is None:
        return None
    end, last = clock() + wait_s, None
    while True:
        if n and n == last:
            return n
        if clock() >= end:
            return n or 0
        last = n
        sleep(poll_s)
        n = typed_char_count(fs, fid)
        if n is None:
            return last or None


class FocusWatch:
    """Polls the planned field's focus while the device types it (a page script may take
    the focus away mid-value and give it back before the after-field check)."""

    def __init__(self, probe, interval=WATCH_INTERVAL_S, check=None):
        """probe: cheap focus query, polled in a thread. check: the full focus + domain check
        (~15 ms), run synchronously each time the device asks whether to go on (guarded typing:
        before every next chunk of a secret value)."""
        import threading
        self.probe, self.interval, self.check = probe, interval, check
        self.lost = False
        self.why = ""
        # AT-SPI (pyatspi / GI) is not thread-safe: the polling thread and the check between
        # chunks must never query at the same time (a concurrent call fails = a false "lost").
        self._lock = threading.Lock()
        self.polls = 0
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, name="focus-watch", daemon=True)

    def _run(self):
        while True:                            # at least one probe, even for an instant field
            with self._lock:
                try:
                    ok = self.probe()
                except Exception as e:         # noqa: BLE001 - an element that vanished = lost
                    ok, self.why = False, "probe: %s" % e.__class__.__name__
            self.polls += 1
            if not ok:
                self.why = self.why or "probe: focus left the field"
                self.lost = True
                return
            if self._stop.wait(self.interval):
                return

    def still_ok(self):
        """Called by the link between chunks (FILL_CONTINUE or FILL_END): False = stop now."""
        if self.lost:
            return False
        if self.check is not None:
            with self._lock:
                try:
                    ok = bool(self.check())
                except Exception as e:         # noqa: BLE001 - element gone / changed = stop
                    ok, self.why = False, "check: %s" % e.__class__.__name__
            if not ok:
                self.why = self.why or "check: focus or domain changed"
                self.lost = True
        return not self.lost

    def __enter__(self):
        self._t.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._t.join(1.0)


def _type_watched(session, index, watch):
    """type_field with the watcher; uses the device's own abort hook when the link has one."""
    import inspect
    try:
        params = inspect.signature(session.type_field).parameters
    except (TypeError, ValueError):
        params = {}
    if "watch" in params:
        return session.type_field(index, after="none", watch=watch.still_ok)
    return session.type_field(index, after="none")


def not_active_message(fs, then):
    """'Click into the X window first ...' + which window has the keyboard instead, when known."""
    other = (fs.window or {}).get("active_other")
    msg = "Click into the %s window first, %s." % (fs.app_name or "target", then)
    if other:
        msg = "The keyboard is in another window (%s) — close it or click into the %s window, %s." % (
            other, fs.app_name or "target", then)
    return msg


EXPIRY_SOON_DAYS = 7              # note when fewer days are left (= link.wire.EXPIRY_SOON_DAYS, the device's "!")


def entry_expiry(session):
    """Days left until the entry's expiry date, from the device's FILL_OK (FillSession.expires_days:
    int, < 0 = expired; None = no date set or the device clock is not valid). Never a secret."""
    d = getattr(session, "expires_days", None)
    return d if isinstance(d, int) and not isinstance(d, bool) else None


def expiry_note(days, title=""):
    """One sentence for the result message, or "" (no date / not soon). Information only: the fill is the same."""
    if days is None or days >= EXPIRY_SOON_DAYS:
        return ""
    what = "The password for %s" % title if title else "This password"
    if days < 0:                       # link: -1 = expired today, -1 - N = expired N whole days ago
        ago = -1 - days
        if ago == 0:
            return " %s expired today — consider changing it." % what
        return " %s expired %d day%s ago — consider changing it." % (what, ago, "" if ago == 1 else "s")
    if days == 0:
        return " %s expires today — consider changing it." % what
    return " %s expires in %d day%s." % (what, days, "" if days == 1 else "s")


@dataclass
class FillResult:
    status: str                    # done | confirm_on_device | refused | blocked | no_entry | no_fields | not_active | wrong_layout | not_allowed | error | dry_run
    message: str                   # one plain sentence for the user (terminal / notification)
    plan: Optional[dict] = None    # the public plan that was (or would have been) sent
    typed: list = field(default_factory=list)       # field ids the device typed
    skipped: list = field(default_factory=list)     # field ids not typed (empty on device, error)
    reason: int = 0                # device refusal reason (link.wire.REASON_*), 0 if none
    submit_pending: bool = False   # the page wants Enter: the user presses it (never sent blind)
    new_password_pending: bool = False  # the device asks its owner whether the site accepted it
    site_says: str = ""            # what the page reported after the change (alert / status text)
    hold: bool = False             # the device asked its owner for this fill (allowed or refused there)
    timing_ms: dict = field(default_factory=dict)
    expires_days: Optional[int] = None  # days until the entry's expiry date (< 0 = expired), None = no date

    def __post_init__(self):
        self.message, self.site_says = mask_pan(self.message), mask_pan(self.site_says)   # no card number in results

    @property
    def ok(self):
        return self.status in ("done", "dry_run", "confirm_on_device")


def _vlm_from_options(options):
    """The vision check is opt-in (options["vlm"]): it costs seconds on a small CPU."""
    if not options.get("vlm"):
        return None
    try:
        from .vlm import VLM_URL_DEFAULT, Vlm
    except ImportError:
        return None
    v = Vlm(options.get("vlm_url") or os.environ.get("INKVAULT_VLM_URL", VLM_URL_DEFAULT))
    return v if v.available() else None


def _llm_from_options(options):
    if not options.get("llm", True):
        return None
    try:
        from .llm import Llm
    except ImportError:
        return None
    llm = Llm(options.get("llm_url") or os.environ.get("INKVAULT_LLM_URL", LLM_URL_DEFAULT))
    return llm if llm.available() else None


def split_code_group(fs, fid):
    """Ids of a split one-time-code field (one box per digit) when fid is its first box, else {fid}.
    The page moves the focus from box to box while the device types the code into the first one
    (rules.classify plans only the first box), so the focus may be on ANY box of that run."""
    try:
        from . import rules
        run = rules._digit_box_run(fs.fields, rules.classify(fs))
    except Exception:                      # noqa: BLE001 - no group: the strict single-field checks
        return {fid}
    if run and fs.fields[run[0]].id == fid:
        return {fs.fields[i].id for i in run}
    return {fid}


def type_page(session, fs, public, indices=None, timing=None, out=None):
    """Type the planned fields of one page through an open device session: focus, re-check focus +
    domain + active window, never append, guarded typing with the focus watch, re-check after every
    field, then the device's Enter only after a verified last field. indices: the device's field index
    for each planned field (a flow grant numbers its login kit, not the page). -> (early FillResult or
    None, typed ids, skipped ids, submitted)."""
    from .link import LinkError
    timing = timing if timing is not None else {}
    out = out or (lambda s: None)
    indices = list(range(len(public["fields"]))) if indices is None else list(indices)
    typed, skipped = [], []
    submitted = False
    domain = public["app"].get("domain")
    types = {f["id"]: f["type"] for f in public["fields"]}

    def stop(why):
        out("stop: %s" % why)
        return (FillResult("error", "Stopped: %s. Nothing more was typed." % why,
                           public, typed, skipped, timing_ms=timing), typed, skipped, submitted)

    def leaked(fid):
        where = focused_element(fs) or "another element"
        return stop("focus moved while the device was typing %s (%s) — part of it may have gone into "
                    "%s; clear that field" % (fid, types[fid].replace("_", " "), where))

    try:
        for i, f in enumerate(public["fields"]):
            fid = f["id"]
            try:
                focus(fs, fid)
                # Guard 5: right before the device types, the planned element must
                # still be focused and the window still on the planned domain.
                focused, now = field_status(fs, fid)
            except PerceptionError as e:
                skipped.append(fid)
                return stop("field %s is gone (%s)" % (fid, e))
            if fs.app_kind == "browser" and now != domain:
                skipped.append(fid)
                return stop("the page moved to %s" % (now or "another page"))
            if not focused:
                skipped.append(fid)
                return stop("focus moved away from %s before typing" % fid)
            # Never append to text that is already there (a retry once typed the user name twice).
            try:
                existing = field_char_count(fs, fid)
            except PerceptionError:
                existing = 0
            if existing:
                if types[fid] in ("password", "current_password", "new_password", "totp"):
                    skipped.append(fid)
                    return stop("field %s (%s) already contains text — clear it or reload the page"
                                % (fid, types[fid].replace("_", " ")))
                out("%s already filled (%d characters) — left as it is" % (fid, existing))
                skipped.append(fid)
                continue
            # Never a key after the value: Tab / Enter could land wherever the focus is by then.
            group = split_code_group(fs, fid)     # a split code moves the focus box by box
            try:
                probes = [focus_probe(fs, g) for g in sorted(group)]
            except PerceptionError as e:
                skipped.append(fid)
                return stop(str(e))
            probe = probes[0] if len(probes) == 1 else (lambda probes=probes: any(p() for p in probes))

            def in_group(group=group):
                for g in sorted(group):
                    focused, now = field_status(fs, g)
                    if focused:
                        return True, now
                return False, now

            def full_check():
                focused, now = in_group()
                return focused and (fs.app_kind != "browser" or now == domain)
            try:
                with FocusWatch(probe, check=full_check) as watch:
                    ok = _type_watched(session, indices[i], watch)
                if watch.lost:
                    out("focus watch: %s" % watch.why)
            except LinkError as e:
                if watch.lost or "abort" in str(e).lower():
                    return leaked(fid)          # the device stopped mid-value (guarded typing)
                raise
            (typed if ok else skipped).append(fid)
            if watch.lost:
                return leaked(fid)
            if ok:
                # Never move on before the field's keys arrived (and never report a silent miss).
                n = settled_count(fs, fid)
                if n == 0:
                    typed.remove(fid)
                    skipped.append(fid)
                    return stop("%s (%s) is still empty after the device typed it — the keys may have gone "
                                "elsewhere; check the page and fill that field yourself"
                                % (fid, types[fid].replace("_", " ")))
            # ...and after EVERY field, the last one included: was it really typed there?
            try:
                focused, now = in_group()
            except PerceptionError:
                focused, now = False, None
            if not focused:
                return leaked(fid)
            if fs.app_kind == "browser" and now != domain:
                return stop("the page moved to %s while typing %s" % (now or "another page", fid))
        # Submit: Enter alone, only now that the last field is verified (device step, v4).
        if public.get("submit") == "enter" and typed and hasattr(session, "submit") and fs.source == "atspi":
            try:
                focused, now = False, None
                for g in sorted(split_code_group(fs, typed[-1])):   # the last box of a split code is fine
                    focused, now = field_status(fs, g)
                    if focused:
                        break
            except PerceptionError:
                focused, now = False, None
            if focused and (fs.app_kind != "browser" or now == domain):
                try:
                    submitted = bool(session.submit())
                except LinkError as e:
                    out("submit not done: %s" % e)
    except LinkError as e:
        return (FillResult("error", "Device error while typing: %s." % e, public, typed, skipped,
                           timing_ms=timing), typed, skipped, submitted)
    return None, typed, skipped, submitted


def layout_problem(device):
    """None, or the plain-words stop when the active keyboard layout is not US (keyboard.py)."""
    from . import keyboard
    try:
        return keyboard.problem(device)
    except Exception:                  # noqa: BLE001 - a broken check never blocks a fill
        return None


def run_fill(device, *, delay=0, options=None):
    """device: link.Device or link.MockDevice (already open). options: dict with
    app (window filter), llm (bool), llm_url, dry_run (bool: plan only), out (callable for
    progress lines), known_titles (entry titles the daemon already read with LIST — reading
    them here would ask the owner on the device every time). Never raises for expected
    outcomes; returns a FillResult."""
    options = dict(options or {})
    out = masked_out(options.get("out"))
    options["out"] = out
    t0 = time.monotonic()
    if delay:
        time.sleep(delay)
    try:
        fs = scrub_fieldset(options.get("fieldset")) or perceive(app_filter=options.get("app"))
    except PerceptionError as e:
        return FillResult("error", "Could not read the window (%s). %s" % (e, MANUAL_HINT))
    if fs.refusal:
        return FillResult("not_allowed", "Not filled: %s. Type it yourself." % fs.refusal, timing_ms=fs.timing_ms)
    if not fs.fields:
        where = fs.domain or fs.app_name or "this window"
        if any("without an accessible document" in w for w in fs.warnings):
            return FillResult("error", "%s does not expose the page to accessibility: start it with "
                              "GNOME_ACCESSIBILITY=1. %s" % (fs.app_name or "The browser", MANUAL_HINT),
                              timing_ms=fs.timing_ms)
        return FillResult("no_fields", "No input fields found in %s. %s" % (where, MANUAL_HINT),
                          timing_ms=fs.timing_ms)
    try:
        plan = planner.build_plan(fs, llm=_llm_from_options(options), known_titles=options.get("known_titles") or (),
                                  vlm=_vlm_from_options(options), part=options.get("part"))
        public = planner.public(plan)
        planner.validate(public)
    except planner.NotAllowed as e:
        return FillResult("not_allowed", "Not filled: %s." % e, timing_ms=fs.timing_ms)
    except planner.PlanningError as e:
        return FillResult("no_fields", "Nothing to fill here: %s. %s" % (e, MANUAL_HINT), timing_ms=fs.timing_ms)
    timing = dict(public.get("timing_ms", {}))
    out("plan: %s on %s — %s" % (public["page"]["kind"], public["app"].get("domain") or public["app"].get("name"),
                                 ", ".join(f["type"] for f in public["fields"])))
    if options.get("dry_run"):
        return FillResult("dry_run", "Plan ready (dry run, nothing sent).", public, timing_ms=timing)
    if fs.window.get("active") is False:
        # Without keyboard focus in that window nothing can be focused or typed: ask now,
        # before the owner is asked on the device.
        return FillResult("not_active", not_active_message(fs, "then start the fill again"), public,
                          timing_ms=timing)
    layout_msg = layout_problem(device)
    if layout_msg:
        # the device types as a US keyboard: under another layout every secret would come out wrong
        return FillResult("wrong_layout", layout_msg, public, timing_ms=timing)

    from .link import LinkError, Refused, wire
    shop_reason = getattr(wire, "REASON_SHOP_TOO_LONG", 7)
    if public["page"]["kind"] == "card_form" and hasattr(wire, "card_screen_fits") and \
            not wire.card_screen_fits(public["app"].get("domain") or ""):
        # the device must show the whole shop host before a card fill; it would refuse (reason 7)
        return FillResult("refused", _shop_too_long(public), public, reason=shop_reason, timing_ms=timing)
    t1 = time.monotonic()
    try:
        session = device.fill_begin(public)
    except Refused as e:
        timing["device_decision"] = int((time.monotonic() - t1) * 1000)
        if e.reason == shop_reason:
            return FillResult("refused", _shop_too_long(public), public, reason=e.reason, timing_ms=timing)
        status = {wire.REASON_PHISHING: "blocked", wire.REASON_NO_ENTRY: "no_entry"}.get(e.reason, "refused")
        msg = {"blocked": "Blocked by the device: this page looks like another site. Nothing was typed.",
               "no_entry": "The device has no entry for %s. Nothing was typed." % public["app"].get("domain"),
               }.get(status, "Not filled: %s." % e)
        return FillResult(status, msg, public, reason=e.reason, timing_ms=timing, hold=status == "refused")
    except LinkError as e:
        return FillResult("error", "Device error: %s." % e, public, timing_ms=timing)
    timing["device_decision"] = int((time.monotonic() - t1) * 1000)

    np_pending = False
    try:
        early, typed, skipped, submitted = type_page(session, fs, public, None, timing, out)
    finally:
        try:
            np_pending = bool(session.end())
        except Exception:
            pass
    if early is not None:
        early.hold = True
        return early
    timing["total"] = int((time.monotonic() - t0) * 1000)
    if public["page"]["kind"] == "change_password" and typed:
        return _change_password_result(public, typed, skipped, submitted, np_pending, fs, timing, out)
    if skipped and not typed:
        return FillResult("error", "Nothing was typed.", public, typed, skipped, timing_ms=timing, hold=True)
    msg = "Filled %d field%s on %s." % (len(typed), "" if len(typed) == 1 else "s",
                                        public["app"].get("domain") or public["app"].get("name"))
    if skipped:
        msg += " Not filled: %s." % ", ".join(skipped)
    pending = public.get("submit") == "enter" and not submitted
    if submitted:
        msg += " Submitted."
    elif pending:
        msg += " Press Enter to continue."
    days = entry_expiry(session)
    msg += expiry_note(days, getattr(session, "entry_title", "") or "")
    if plan.get("_csc"):
        msg += " " + planner.CSC_HINT
    res = FillResult("done", msg, public, typed, skipped, timing_ms=timing, submit_pending=pending, hold=True,
                     expires_days=days)
    if plan.get("_next_part") == "card" and not options.get("part"):
        return _then_card(device, options, fs, res, out)
    return res


def _then_card(device, options, fs, first, out):
    """The address part is done; the card is a second fill with its own confirmation on the
    device (a different entry). Never Enter / Pay afterwards."""
    out("card part: a second confirmation on the device")
    second = run_fill(device, options=dict(options, part="card", fieldset=options.get("fieldset") or fs))
    msg = "Address: %s Card: %s" % (first.message, second.message)
    status = "done" if second.ok else second.status
    return FillResult(status, msg, second.plan or first.plan, first.typed + second.typed,
                      first.skipped + second.skipped, reason=second.reason, hold=True,
                      timing_ms=first.timing_ms, expires_days=first.expires_days)


MANUAL_HINT = "Use manual mode on the device: open the entry and press TYPE (B4)."


def _shop_too_long(public):
    return ("Not filled: the shop's address %s is too long for the device to show in full, and it never fills a "
            "card for a shop it cannot show. Nothing was typed — type the card yourself."
            % (public["app"].get("domain") or "?"))

PW_OK = ["password was changed", "password has been changed", "password changed", "password updated",
         "password has been updated", "successfully changed", "password was updated", "new password saved"]
PW_ERR = ["do not match", "don't match", "doesn't match", "does not match", "too short", "at least", "too weak",
          "incorrect", "wrong", "invalid", "not accepted", "try again", "must contain", "was used before"]


def read_result(fs, timeout=8.0, poll=0.4):
    """After the change-password submit, what does the page say? -> ("ok"|"error"|"unknown", text).
    Reads alerts / status texts only (never field values)."""
    from .rules import has_word, norm
    from .steps import signature
    sig = signature(fs) if fs.source == "atspi" else None
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        time.sleep(poll)
        try:
            now = perceive(source="atspi", app_filter=None, settle=False)
        except PerceptionError:
            continue
        if now.busy or (sig is not None and signature(now) == sig):
            continue
        texts = list(now.alerts) + list(now.headings[:2]) + list(now.texts[:8])
        for t in texts:
            if has_word(norm(t), PW_OK):
                return "ok", t[:80]
        for t in texts:
            if has_word(norm(t), PW_ERR):
                return "error", t[:80]
        return "unknown", (now.alerts[0] if now.alerts else "")[:80]
    return "unknown", ""


def _change_password_result(public, typed, skipped, submitted, np_pending, fs, timing, out):
    """Change password: the device typed a password it generated itself; it keeps it as pending until its
    owner says on the device whether the site accepted it (hold B4 = save, B1 = keep the old one)."""
    site = public["app"].get("domain") or public["app"].get("name")
    verdict, text = ("unknown", "")
    if submitted and fs.source == "atspi":
        verdict, text = read_result(fs)
    out("change password on %s: device pending=%s, site says %s %r" % (site, np_pending, verdict, text))
    if not np_pending:
        return FillResult("done", "New password typed on %s. %s" % (
            site, "Submitted." if submitted else "Press Enter to continue."), public, typed, skipped,
            timing_ms=timing, submit_pending=not submitted, site_says=text, hold=True)
    if verdict == "ok":
        msg = ("%s reports: \"%s\". Confirm on the device: hold B4 to save the new password." % (site, text))
    elif verdict == "error":
        msg = ("%s reports a problem: \"%s\". Press B1 on the device to keep the old password." % (site, text))
    elif not submitted:
        msg = ("New password typed on %s. Press Enter, check the page, then on the device: hold B4 = it "
               "worked (save), B1 = keep the old password." % site)
    else:
        msg = ("New password sent to %s. Check the page, then on the device: hold B4 = it worked (save), "
               "B1 = keep the old password." % site)
    return FillResult("confirm_on_device", msg, public, typed, skipped, timing_ms=timing,
                      submit_pending=not submitted, new_password_pending=True, site_says=text, hold=True)
AI_DIR = os.environ.get("INKVAULT_AI_DIR", os.path.expanduser("~/inkvault-ai"))
MODEL_FILES = {"1.7b": "Qwen3-1.7B-Q4_K_M.gguf", "0.6b": "Qwen3-0.6B-Q8_0.gguf"}


def _has(mod):
    try:
        importlib.import_module(mod)
        return True
    except Exception:
        return False


def _a11y_apps(timeout_s=2.0):
    """Names of the applications on the accessibility bus (None if it cannot be read)."""
    import threading
    box = {}

    def read():
        try:
            import pyatspi
            box["apps"] = [a.name or "" for a in pyatspi.Registry.getDesktop(0) if a is not None]
        except Exception as e:                     # noqa: BLE001 - reported, never raised
            box["error"] = str(e)
    t = threading.Thread(target=read, daemon=True)
    t.start()
    t.join(timeout_s)
    return box.get("apps")


def doctor(device=None):
    """What works on this machine and which mode the agent runs in. With an open device
    (the daemon's), its build options are listed too (GET_INFO caps: False = not built or unknown).

    Keys (stable for the app): pyatspi, jsonschema, tesseract, screenshot, a11y_bus, llm,
    perception, planner, manual_only; plus `checks` (id, ok, text, fix) and `summary`."""
    from .llm import Llm
    info = {
        "pyatspi": _has("pyatspi"),
        "jsonschema": _has("jsonschema"),
        "tesseract": bool(shutil.which("tesseract")),
        "screenshot": next((t for t in ("grim", "gnome-screenshot") if shutil.which(t)), None),
        "a11y_bus": bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS")),
        "llm": Llm(os.environ.get("INKVAULT_LLM_URL", LLM_URL_DEFAULT)).available(),
    }
    try:
        from .vlm import VLM_URL_DEFAULT, Vlm
        info["vlm"] = Vlm(os.environ.get("INKVAULT_VLM_URL", VLM_URL_DEFAULT)).available()
    except Exception:                          # noqa: BLE001 - optional
        info["vlm"] = False
    apps = _a11y_apps() if info["pyatspi"] and info["a11y_bus"] else None
    browsers = sorted({a for a in (apps or []) if a.lower() in ("firefox", "chromium", "google chrome")})
    models = {k: os.path.exists(os.path.join(AI_DIR, "models", f)) for k, f in MODEL_FILES.items()}

    checks = [
        {"id": "atspi", "ok": info["pyatspi"], "text": "Accessibility library (reads fields and labels)",
         "fix": "sudo apt install python3-pyatspi"},
        {"id": "a11y_bus", "ok": info["a11y_bus"] and apps is not None,
         "text": "Accessibility bus of the desktop session",
         "fix": "run inside the desktop session (DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$UID/bus)"},
        {"id": "browser", "ok": bool(browsers),
         "text": "Browser visible to accessibility: %s" % (", ".join(browsers) or "none"),
         "fix": "start Firefox with GNOME_ACCESSIBILITY=1 (or Chromium with --force-renderer-accessibility)"},
        {"id": "llm", "ok": info["llm"], "text": "Local AI model (llama-server on 127.0.0.1)",
         "fix": "host/tools/llm_server.sh start 1.7b — without it the rules still fill known forms"},
        {"id": "models", "ok": models["1.7b"], "text": "Model files in %s" % os.path.join(AI_DIR, "models"),
         "fix": "host/tools/ai_setup.sh models"},
        {"id": "ocr", "ok": info["tesseract"] and bool(info["screenshot"]),
         "text": "OCR fallback (screenshot + tesseract) for apps without accessibility",
         "fix": "sudo apt install tesseract-ocr grim"},
        {"id": "schema", "ok": info["jsonschema"], "text": "Fill plan schema check",
         "fix": "sudo apt install python3-jsonschema"},
        {"id": "vlm", "ok": info.get("vlm", False), "text": "Vision check of the page (optional, slow)",
         "fix": "host/tools/llm_server.sh start-vlm"},
    ]
    if device is not None:
        try:
            caps = dict((device.info() or {}).get("caps") or {})
        except Exception:                      # noqa: BLE001 - device busy / gone: no caps shown
            caps = {}
        info["device_caps"] = caps
        checks.append({"id": "flow_grant", "ok": bool(caps.get("flow_grant")),
                       "text": "Device: one confirmation per sign-in (flow grant)",
                       "fix": "firmware built with FLOW=ON; without it every sign-in page is confirmed"})
        checks.append({"id": "new_password", "ok": bool(caps.get("new_password")),
                       "text": "Device: generates new passwords (change password)",
                       "fix": "firmware built with NEWPW=ON"})
    modes = []
    if info["pyatspi"] and info["a11y_bus"] and apps is not None:
        modes.append("atspi")
    import importlib.util
    if info["tesseract"] and info["screenshot"] and importlib.util.find_spec("inkvault_agent.perceive.ocr"):
        modes.append("ocr")
    info["perception"] = modes
    for c in checks:
        if c["id"] == "ocr" and c["ok"] and "ocr" not in modes:
            c["ok"], c["fix"] = False, "OCR perception is not part of this agent version yet"
    info["planner"] = "rules+llm" if info["llm"] else "rules"
    info["manual_only"] = not modes
    info["browsers"] = browsers
    info["checks"] = checks
    if not modes:
        info["summary"] = "Manual mode only: the agent cannot read the screen. " + MANUAL_HINT
    elif "atspi" not in modes:
        info["summary"] = "Screen text only (OCR): fills work where labels are readable."
    elif not info["llm"]:
        info["summary"] = "Rules only: known logins, 2FA and address forms work; local AI is off."
    else:
        info["summary"] = "Full: accessibility + local AI."
    return info
