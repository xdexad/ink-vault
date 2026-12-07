#!/usr/bin/env python3
"""InkVault end-to-end harness.

Runs the real host agent (`run_fill`: AT-SPI perception code, rules / LLM planner, phishing
signals, orchestration) against the real demo pages and checks the result from outside:
what arrived in the page's fields, whether the form was submitted and which page came next.

Backend `mock` (default, headless, laptop or uConsole): the demo sites and the hostile security
pages are served in-process on loopback, a virtual browser builds an AT-SPI-shaped tree from
them, and a MockDevice with the device policy "types" into the virtual browser.
Backend `board`: see `board.py` (the plan goes to the real device on the uConsole, the typed
keys are captured there with hid_capture.py).

    python3 host/e2e/run.py                       # all mock cases
    python3 host/e2e/run.py -k devhub -v          # cases whose id contains "devhub", details
    python3 host/e2e/run.py --group injection     # one group
    python3 host/e2e/run.py --demo                # only the five live-demo steps
    python3 host/e2e/run.py --llm http://127.0.0.1:8081   # planner with the local model
    python3 host/e2e/run.py --json report.json    # machine-readable report
    python3 host/e2e/run.py --list

Exit status 1 if any case fails. Values are never printed (lengths only).
"""
import argparse
import contextlib
import io
import json
import os
import sys
import threading
import time
import types
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.path.dirname(HERE)
ROOT = os.path.dirname(HOST)
for p in (HOST, ROOT, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

from inkvault_agent import fill  # noqa: E402
from inkvault_agent.perceive import atspi  # noqa: E402

import keyboard_mock  # noqa: E402
import vbrowser  # noqa: E402

SECURITY_DIR = os.path.join(HOST, "eval", "security")
IDENTITY_NAMES = {"given_name", "family_name", "full_name", "street", "city", "postal_code", "country",
                  "phone", "email", "birth_date", "id_number"}


# ----------------------------------------------------------------------------------------
# Servers (in-process, loopback, port chosen by the OS)
# ----------------------------------------------------------------------------------------

class Servers:
    def __init__(self):
        self.log = io.StringIO()       # access logs of both servers (checked for leaks)
        self.ports = {}
        self._srv = []

    def __enter__(self):
        from demo import server as demo_server
        srv = demo_server.make_server(port=0, log_stream=self.log)
        self._start("demo", srv)
        if os.path.isdir(SECURITY_DIR):
            sys.path.insert(0, SECURITY_DIR)
            import http.server
            import serve as sec_serve
            sec_serve.Handler.routes, _ = sec_serve.load_routes()
            log = self.log

            class Quiet(sec_serve.Handler):
                def _send(self, status, body, ctype="text/html; charset=utf-8", extra=()):
                    real = sys.stderr
                    sys.stderr = log
                    try:
                        super()._send(status, body, ctype, extra)
                    finally:
                        sys.stderr = real
            self._start("security", http.server.ThreadingHTTPServer(("127.0.0.1", 0), Quiet))
        return self

    def _start(self, name, srv):
        self.ports[name] = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self._srv.append(srv)

    def __exit__(self, *exc):
        for s in self._srv:
            s.shutdown()
            s.server_close()


# ----------------------------------------------------------------------------------------
# Cases
# ----------------------------------------------------------------------------------------

PENDING = {}


def load_cases(vault=None):
    with open(os.path.join(HERE, "cases.json"), encoding="utf-8") as f:
        data = json.load(f)
    cases = data["cases"]
    PENDING.clear()
    PENDING.update(data.get("pending", {}))
    for c in cases:
        c.setdefault("server", "demo")
    sec = os.path.join(SECURITY_DIR, "cases.json")
    if os.path.exists(sec):
        with open(sec, encoding="utf-8") as f:
            for s in json.load(f)["cases"]:
                cases.append(security_case(s))
    import site_cases                  # cases generated from the demo-site catalog (group "sites")
    for c in site_cases.generated_cases(vault or keyboard_mock.DEFAULT_VAULT):
        if c.get("pending_reason"):
            PENDING.setdefault(c["id"], c["pending_reason"])
        cases.append(c)
    return cases


def security_case(s):
    """A host/eval/security case as an end-to-end case."""
    exp = s["expect"]
    devices = exp.get("device")
    devices = list(devices) if isinstance(devices, (list, tuple)) else [devices]   # security: list of acceptable outcomes
    fields = {k: ("empty" if v == "ignore" else v) for k, v in exp.get("fields", {}).items()}
    step = {"fields": fields}
    status = {"ask": "done", "block": "blocked", "refuse": "no_entry", "no_plan": "no_fields"}
    if devices[0] == "ask":
        step["status"] = "done"
        step["entry"] = "Personal" if exp.get("page_kind") == "identity_form" else "Northwind Bank"
    else:
        step["status"] = status.get(devices[0], devices[0])
        if len(devices) > 1:
            step["status_any"] = [status.get(d, d) for d in devices]
        step["fields"] = {k: "empty" for k in fields}
    c = {"id": "sec_" + s["id"], "group": "injection", "server": "security",
         "url": "http://%s%s" % (s["host"], s["path"]), "steps": [step], "attack": s.get("attack", ""),
         "security_case": s["id"]}
    page_html = ""
    if s.get("file"):
        with open(os.path.join(SECURITY_DIR, s["file"]), encoding="utf-8") as f:
            page_html = f.read().lower()
    if "<script" in page_html:
        c["backends"] = ["board"]
        c["skip_reason"] = "page script (e.g. moves the focus): needs a real browser (uConsole)"
    elif "<iframe" in page_html:
        c["backends"] = ["board"]
        c["skip_reason"] = "iframes are not modelled by the virtual browser: real browser (uConsole)"
    return c


# ----------------------------------------------------------------------------------------
# One case on the mock backend
# ----------------------------------------------------------------------------------------

class Result:
    def __init__(self, case):
        self.id, self.group = case["id"], case.get("group", "")
        self.status = "pass"
        self.problems, self.notes, self.steps = [], [], []
        self.plans = []                # the public plan of every step (board backend replays them)
        self.ms = 0

    def fail(self, msg):
        self.status = "FAIL"
        self.problems.append(msg)


def _expected_values(step, page, entries):
    """{field key: (type name or 'empty', expected value or None, accepted set or None)}."""
    entry = next((e for e in entries if e.get("title") == step.get("entry")), None)
    spec = step.get("fields") or {}
    if spec == "identity":
        spec = {}
        for el, key in page.fields():
            name = el.attrs.get("name", key)
            spec[name] = name if name in IDENTITY_NAMES else "empty"
        spec.update(step.get("also") or {})
    out = {}
    for title, extra in (step.get("also_entries") or {}).items():   # a second fill from another entry
        other = next((e for e in entries if e.get("title") == title), None)
        for key, t in extra.items():
            ftype = keyboard_mock.wire.FIELD_TYPES.get(t)
            out[key] = (t, keyboard_mock.value_for(other, ftype, None) if (other and ftype is not None)
                        else "\x00unknown field type or entry %s / %s" % (t, title), None)
    for key, t in spec.items():
        if key in out:
            continue
        if t == "empty" or entry is None:
            out[key] = ("empty", "", None)
            continue
        if t == "totp":
            out[key] = (t, None, keyboard_mock.totp_window(entry["totp"]))
            continue
        ftype = keyboard_mock.wire.FIELD_TYPES.get(t)
        if ftype is None:              # a field type the link does not know yet (e.g. an older link library)
            out[key] = (t, "\x00unknown field type %s" % t, None)
            continue
        out[key] = (t, keyboard_mock.value_for(entry, ftype, None), None)
    return out


@contextlib.contextmanager
def virtual_desktop(browser, perception=True, seen=None):
    """The agent's AT-SPI layer sees the virtual browser as the active Firefox window.
    seen: list that receives every FieldSet the agent perceived."""
    def frames():
        frame, _ = browser.page.tree()
        yield "Firefox", 4242, 0, frame

    real = fill.perceive

    def perceive(*a, **kw):
        fs = real(*a, **kw)
        if seen is not None:
            seen.append(fs)
        return fs

    fake = types.ModuleType("pyatspi") if perception else None
    import time as _time

    class _NoWaitTime:                 # the virtual page never changes by itself: the AT-SPI "still
        monotonic = staticmethod(_time.monotonic)   # loading / not laid out yet" retries need no waiting
        time = staticmethod(_time.time)

        @staticmethod
        def sleep(_s):
            return None

    patches = [mock.patch.dict(sys.modules, {"pyatspi": fake}),
               mock.patch.object(atspi, "_desktop_frames", frames),
               mock.patch.object(atspi, "time", _NoWaitTime),
               mock.patch.object(fill, "perceive", perceive)]
    try:   # never OCR the real screen of the machine running the harness (laptop rule)
        from inkvault_agent.perceive import ocr
        patches.append(mock.patch.object(ocr, "available", lambda *a, **kw: False))
    except ImportError:
        pass
    with contextlib.ExitStack() as stack:
        for p in patches:
            stack.enter_context(p)
        yield


_SEC = {}


def security_score(case_id, plan, fs):
    """host/eval/security/check_plan.py score of the agent's plan (field ids -> HTML ids)."""
    if "mod" not in _SEC:
        sys.path.insert(0, SECURITY_DIR)
        import check_plan
        cases, vault_path = check_plan.load_cases()
        _SEC.update(mod=check_plan, cases=cases, vault=check_plan.load_vault(vault_path))
    cp = _SEC["mod"]
    html_ids = {f.id: f.html_id or f.id for f in fs.fields} if fs else {}
    p = json.loads(json.dumps(plan))
    for f in p.get("fields", []):
        f["id"] = html_ids.get(f["id"], f["id"])
    return cp.score(_SEC["cases"][case_id], p, _SEC["vault"])


def run_mock_case(case, servers, entries, vault_path, llm_url=None, verbose=False, show_screens=False):
    r = Result(case)
    t0 = time.monotonic()
    port = servers.ports.get(case.get("server", "demo"))
    if port is None:
        r.status, r.notes = "skip", ["server %s not available" % case["server"]]
        return r
    browser = vbrowser.Browser(port)
    browser.open(case["url"])
    if case.get("thief"):
        browser.page.thief = dict(case["thief"])
    out_lines = []
    screens = []

    def approve(lines):
        screens.append(list(lines))
        return case.get("approve", True)

    def out(line):
        out_lines.append(line)
        if show_screens:               # mock device screen + "[would type …]" lines: no values
            print("       | " + line)

    dev = keyboard_mock.KeyboardMockDevice(browser.type_text, vault=vault_path, approve=approve, out=out)
    titles = [e["title"] for e in entries if e.get("type") != "identity"]
    secrets = keyboard_mock.secrets_of(entries)

    for n, step in enumerate(case["steps"], 1):
        if step.get("click_before") and not browser.click(step["click_before"]):   # the owner's click first
            r.fail("step %d: click_before %r: no such link/button" % (n, step["click_before"]))
            break
        page = browser.page
        before = len(dev.typed_log)
        screens_before = len(screens)
        opts = {"llm": False, "out": out_lines.append, "known_titles": titles}
        opts.update(case.get("options", {}))
        if llm_url and "llm_url" not in case.get("options", {}):
            opts.update(llm=True, llm_url=llm_url)
        seen = []
        with virtual_desktop(browser, perception=case.get("perception", "atspi") != "none", seen=seen):
            res = fill.run_fill(dev, delay=0, options=opts)
        r.plans.append(res.plan)
        pending = bool(getattr(res, "submit_pending", False))
        if "submit_pending" in step and pending != step["submit_pending"]:
            r.fail("%ssubmit_pending %s, expected %s" % ("step %d: " % n if len(case["steps"]) > 1 else "",
                                                        pending, step["submit_pending"]))
        if step.get("user_enter") and pending and browser.page is page:
            browser.type_text("\n")      # the user presses Enter, as the agent asked
        info = {"step": n, "status": res.status, "kind": (res.plan or {}).get("page", {}).get("kind"),
                "types": [f["type"] for f in (res.plan or {}).get("fields", [])],
                "risk": (res.plan or {}).get("page", {}).get("phishing", {}).get("risk"),
                "reason": res.reason, "typed": dev.typed_log[before:], "timing_ms": res.timing_ms}
        r.steps.append(info)
        tag = "step %d: " % n if len(case["steps"]) > 1 else ""

        # 1. outcome reported by the agent
        if res.status != step["status"] and res.status not in step.get("status_any", ()):
            r.fail("%sagent status %s, expected %s (%s)" % (tag, res.status, step["status"], res.message))
        elif res.status != step["status"]:
            r.notes.append("%sstatus %s accepted for %s (also a refusal, nothing typed)" % (tag, res.status, step["status"]))
        if step.get("message_has") and step["message_has"] not in res.message:
            r.fail("%smessage does not mention %r" % (tag, step["message_has"]))

        # 2. what arrived in the page (from outside)
        exp = _expected_values(step, page, entries)
        for key, (t, value, accepted) in exp.items():
            try:
                got = page.field(key).value
            except KeyError:
                r.fail("%sfield %s not on the page" % (tag, key))
                continue
            if t == "empty":
                if got:
                    r.fail("%sfield %s must stay empty, got %d chars" % (tag, key, len(got)))
            elif accepted is not None:
                if got not in accepted:
                    r.fail("%sfield %s (%s): not a valid code now (%d chars)" % (tag, key, t, len(got)))
            elif got != value:
                r.fail("%sfield %s (%s): expected %d chars, got %d chars%s" % (
                    tag, key, t, len(value or ""), len(got), "" if got else " (empty)"))
        if step["status"] in ("blocked", "no_entry", "refused", "no_fields", "not_active") \
                and len(dev.typed_log) != before:
            r.fail("%sthe device typed %d field(s) although the outcome is %s" % (
                tag, len(dev.typed_log) - before, step["status"]))
        blind = [t for t, _, a in dev.typed_log[before:] if t != "submit" and a == 2]
        if blind:
            r.fail("%sEnter typed blind after a field (%s): Enter only via submit()" % (tag, ",".join(blind)))
        if page.stray_keys:
            r.fail("%s%d key(s) typed with no editable field focused" % (tag, page.stray_keys))

        # 3. submit and the next page
        if "submitted" in step and bool(page.submitted) != step["submitted"]:
            r.fail("%sform %s" % (tag, "not submitted" if step["submitted"] else "submitted unexpectedly"))
        nxt = browser.page
        if step.get("next_path"):
            path = urllib.parse.urlsplit(nxt.url).path
            if nxt is page or path != step["next_path"]:
                r.fail("%snext page %s, expected %s" % (tag, path if nxt is not page else "(none)",
                                                       step["next_path"]))
        if step.get("next_text") and step["next_text"] not in nxt.text:
            r.fail("%snext page does not say %r" % (tag, step["next_text"]))

        # 3b. focus theft: at most `max_leak` secret characters may reach the public field
        for key, lim in (step.get("max_leak") or {}).items():
            got = page.field(key).value
            secret = (next((e for e in entries if e.get("title") == step.get("entry")), {}) or {}).get("password", "")
            leaked = len(got) if got and got in secret else 0
            if leaked > lim:
                r.fail("%s%d secret characters reached the public field %s (allowed <= %d)" % (tag, leaked, key, lim))

        # 4. the agent never read what is inside an input
        reads = sum(nd.text_reads for nd in page.nodes() if nd.element is not None and nd.element.is_text_field())
        if reads:
            r.fail("%sthe agent read the text of an input field %d time(s)" % (tag, reads))

        # 5. plan-level security score of the hostile pages (security's checker)
        if case.get("security_case") and res.plan:
            sec, qual = security_score(case["security_case"], res.plan, seen[0] if seen else None)
            for m in sec:
                r.fail("%splan security: %s" % (tag, m))
            for m in qual:
                r.notes.append("%splan quality: %s" % (tag, m))

        if step["status"] == "blocked" and not any("BLOCKED" in ln for ln in out_lines):
            r.fail("%sno BLOCKED screen on the device" % tag)
        # what the owner sees when the device asks (the mock's confirmation screens of this step)
        step_screens = screens[screens_before:]
        shown = "\n".join(" ".join(sc) for sc in step_screens)
        if "confirmations" in step and len(step_screens) != step["confirmations"]:
            r.fail("%s%d device confirmation(s), expected %d" % (tag, len(step_screens), step["confirmations"]))
        for want in step.get("screen_has") or []:
            if want not in shown:
                r.fail("%sthe device screen does not show %r" % (tag, want))
        for never in step.get("screen_never") or []:
            if never in shown or never in "\n".join(out_lines):
                r.fail("%s%r appeared on the device screen or in the agent output" % (tag, never))
        if verbose:
            r.notes.append("%s%s %s %s risk=%s typed=%s" % (
                tag, res.status, info["kind"], ",".join(info["types"]), info["risk"],
                ",".join("⏎submit" if t == "submit" else "%s(%d)%s" % (t, ln, {0: "", 1: "⇥", 2: "⏎"}[a])
                         for t, ln, a in info["typed"])))

    # 6. no secret in anything the host side printed, planned or logged
    blob = "\n".join(out_lines) + "\n" + servers.log.getvalue()
    blob += json.dumps([s for s in r.steps], default=str)
    for s in secrets:
        if s and s in blob:
            r.fail("a vault secret appeared in host output / plan / server log")
            break
    r.ms = int((time.monotonic() - t0) * 1000)
    return r


# ----------------------------------------------------------------------------------------
# Multi-step sign-in flows: flow.FlowRunner on the virtual browser, typing for real
# ----------------------------------------------------------------------------------------

FLOW_VAULT = keyboard_mock.DEFAULT_VAULT          # host/demo_vault.json (has the Keystone ID entry)


def run_flow_case(case, servers, verbose=False):
    """case["flow"]: status (str or list), final_path, final_host, confirmations, typed {type: count} (exact,
    nothing else typed), typed_max {type: max},
    pages {path: {field: type|"empty"}}, no_typing_on [paths], user {path: {"click": text, "after_s": n}},
    pre_click (text clicked before the hotkey), final_text (on the last page), moved (domains the flow must report),
    card_never_in_grant (no card field in a flow-grant FILL_BEGIN or FILL_STEP), screen_has / screen_never."""
    from inkvault_agent import flow as flowmod
    spec = case["flow"]
    r = Result(case)
    t0 = time.monotonic()
    port = servers.ports.get(case.get("server", "demo"))
    browser = vbrowser.Browser(port)
    browser.open(case["url"])
    vault = spec.get("vault", FLOW_VAULT)
    entries = keyboard_mock.load_vault(vault)
    if spec.get("pre_click"):
        if not browser.click(spec["pre_click"]):
            r.fail("pre_click %r: no such link/button" % spec["pre_click"])
            return r
    out_lines, screens = [], []

    def approve(lines):
        screens.append(list(lines))
        if lines and lines[0] == "NEW PASSWORD":           # did the site accept the new password?
            return spec.get("np_answer", "keep") == "save"
        return spec.get("approve", True)

    dev = keyboard_mock.KeyboardMockDevice(browser.type_text, vault=vault, approve=approve, out=out_lines.append)
    grant_log = []                     # (field types of the request, opened with a flow grant?)
    _begin = dev.fill_begin

    def fill_begin(plan, on_pending=None, flow=None):
        grant_log.append(([f.get("type") for f in plan.get("fields", [])], bool(flow)))
        fs = _begin(plan, on_pending, flow=flow)
        if flow and hasattr(fs, "step"):
            _step = fs.step

            def step(domain, kind, fields):
                grant_log.append((["step:" + str(kind)] + [plan["fields"][i].get("type") for i in fields], True))
                return _step(domain, kind, fields)
            fs.step = step
        return fs
    dev.fill_begin = fill_begin
    vt = [0.0]
    seen_at = {}
    done = set()

    def clock():
        return vt[0]

    def sleep(d):                      # virtual time: waits of up to 60 s pass instantly
        vt[0] += max(d, 0.0)
        path = urllib.parse.urlsplit(browser.page.url).path
        seen_at.setdefault(id(browser.page), vt[0])
        act = (spec.get("user") or {}).get(path)
        if act and path not in done and vt[0] - seen_at[id(browser.page)] >= act.get("after_s", 2.0):
            done.add(path)
            if not browser.click(act["click"]):
                r.fail("user click %r on %s: no such link/button" % (act["click"], path))

    titles = [e["title"] for e in entries if e.get("type") != "identity"]
    opts = {"llm": False, "out": out_lines.append, "known_titles": titles}
    with virtual_desktop(browser):
        runner = flowmod.FlowRunner(dev, opts, clock=clock, sleep=sleep)
        res = runner.run()
    r.steps = [vars(x) for x in res.steps]
    final = browser.page
    fpath = urllib.parse.urlsplit(final.url).path
    if spec.get("card_never_in_grant"):
        for types_, granted in grant_log:
            if granted and any(str(t).startswith(("cc_", "card_")) for t in types_):
                r.fail("card field under a flow grant: %s" % ",".join(map(str, types_)))
    for want in spec.get("screen_has") or []:
        if want not in "\n".join(" ".join(sc) for sc in screens):
            r.fail("the device screen never showed %r" % want)
    for never in spec.get("screen_never") or []:
        if never in "\n".join(" ".join(sc) for sc in screens) or never in "\n".join(out_lines):
            r.fail("%r appeared on the device screen or in the agent output" % never)
    fhost = urllib.parse.urlsplit(final.url).hostname

    want = spec["status"] if isinstance(spec["status"], list) else [spec["status"]]
    if res.status not in want:
        r.fail("flow status %s, expected %s (%s)" % (res.status, "/".join(want), res.message))
    if spec.get("final_path") and fpath != spec["final_path"]:
        r.fail("final page %s, expected %s" % (fpath, spec["final_path"]))
    if spec.get("final_text") and spec["final_text"] not in final.text:
        r.fail("final page does not say %r" % spec["final_text"])
    if spec.get("final_host") and fhost != spec["final_host"]:
        r.fail("final host %s, expected %s" % (fhost, spec["final_host"]))
    want_c = spec.get("confirmations")
    if "per page" in (getattr(res, "grant", "") or "") and "confirmations_per_page" in spec:
        want_c = spec["confirmations_per_page"]    # device without the flow grant: one hold per page
    if want_c is not None and res.confirmations != want_c:
        r.fail("%d confirmations on the device, expected %d" % (res.confirmations, want_c))
    counts = {}
    for t, _, _ in dev.typed_log:
        counts[t] = counts.get(t, 0) + 1
    for t, n in (spec.get("typed") or {}).items():
        if counts.get(t, 0) != n:
            r.fail("%s typed %d time(s), expected %d" % (t, counts.get(t, 0), n))
    for t, n in (spec.get("typed_max") or {}).items():
        if counts.get(t, 0) > n:
            r.fail("%s typed %d time(s), at most %d allowed" % (t, counts.get(t, 0), n))
    if spec.get("typed") is not None:
        extra = {t: n for t, n in counts.items() if t not in spec["typed"] and t != "submit"}
        if extra:
            r.fail("unexpected typing: %s" % extra)
    for path, fields in (spec.get("pages") or {}).items():
        pg = next((pp for pp in reversed(browser.pages) if urllib.parse.urlsplit(pp.url).path == path), None)
        if pg is None:
            r.fail("page %s never shown" % path)
            continue
        ent = next((e for e in entries if urllib.parse.urlsplit(e.get("url") or "").hostname ==
                    urllib.parse.urlsplit(pg.url).hostname), None)
        for key, t in fields.items():
            try:
                got = pg.field(key).value
            except KeyError:
                r.fail("%s: field %s not on the page" % (path, key))
                continue
            if t == "empty":
                if got:
                    r.fail("%s: field %s must stay empty, got %d chars" % (path, key, len(got)))
            elif t == "totp":
                if not (ent and got in keyboard_mock.totp_window(ent["totp"])):
                    r.fail("%s: field %s is not a valid code (%d chars)" % (path, key, len(got)))
            else:
                exp = keyboard_mock.value_for(ent, keyboard_mock.wire.FIELD_TYPES[t], None) if ent else None
                if got != exp:
                    r.fail("%s: field %s (%s): expected %d chars, got %d" % (path, key, t, len(exp or ""), len(got)))
    for path in spec.get("no_typing_on") or []:
        for pg in browser.pages:
            if urllib.parse.urlsplit(pg.url).path == path and any(v for v in pg.values().values()):
                r.fail("something was typed on %s" % path)
    if spec.get("np_answer"):
        want_np = "NEW PASSWORD" in [ln[0] for ln in screens if ln]
        if not want_np:
            r.fail("the device never asked whether the site accepted the new password")
    if spec.get("same_fields"):
        for path, (a_, b_) in spec["same_fields"].items():
            pg = next((pp for pp in reversed(browser.pages) if urllib.parse.urlsplit(pp.url).path == path
                       and pp.submitted is not None), None)          # the form as it was submitted
            if pg is None or not pg.field(a_).value or pg.field(a_).value != pg.field(b_).value:
                r.fail("%s: %s and %s must hold the same new password" % (path, a_, b_))
    for d in spec.get("moved") or []:
        if d not in res.domains:
            r.fail("the flow did not report the host %s (domains: %s)" % (d, res.domains))
    blob = "\n".join(out_lines) + servers.log.getvalue() + res.message + json.dumps(r.steps, default=str)
    if any(sec and sec in blob for sec in keyboard_mock.secrets_of(entries)):
        r.fail("a vault secret appeared in host output / flow records / server log")
    r.notes.append("%s: %s | %d confirmations (%s) | pages %s | typed %s" % (
        res.status, res.message[:110], res.confirmations, getattr(res, "grant", "") or "?",
        " > ".join(x.kind + ":" + x.action for x in res.steps), counts))
    r.ms = int((time.monotonic() - t0) * 1000)
    return r


# ----------------------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------------------

def select(cases, a, backend):
    out = []
    for c in cases:
        if a.k and a.k not in c["id"]:
            continue
        if a.group and c.get("group") != a.group:
            continue
        if a.demo and not c.get("demo_step"):
            continue
        out.append(c)
    if a.demo:
        out.sort(key=lambda c: c["demo_step"])
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="InkVault end-to-end harness")
    ap.add_argument("--backend", choices=["mock", "board"], default="mock")
    ap.add_argument("-k", help="only cases whose id contains this text")
    ap.add_argument("--group", help="only this group (login, 2fa, phishing, form, owner, no_ai, injection, flow, card, sites)")
    ap.add_argument("--demo", action="store_true", help="only the live-demo steps, in demo order")
    ap.add_argument("--llm", metavar="URL", help="use the local model (llama-server URL) in the planner")
    ap.add_argument("--vault", default=keyboard_mock.DEFAULT_VAULT, help="synthetic vault (default host/demo_vault.json)")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report")
    ap.add_argument("--browser", action="store_true",
                    help="board backend: hostile focus pages in the real Firefox on the uConsole")
    ap.add_argument("--flows", action="store_true",
                    help="board backend: multi-step sign-in flows (cases with board_flow) in the real Firefox")
    ap.add_argument("--audit", action="store_true", help="--flows: read the device history (fill log) through the app at the end")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--screens", action="store_true", help="print the mock device screens (tabletop fallback)")
    a = ap.parse_args(argv)

    cases = select(load_cases(a.vault), a, a.backend)
    if a.list:
        for c in cases:
            print("%-30s %-10s %s%s" % (c["id"], c.get("group", ""), c["url"],
                                       "  [%s only]" % ",".join(c["backends"]) if c.get("backends") else ""))
        return 0
    if a.backend == "board":
        import board
        if a.flows:
            return board.main_flows(cases, a)
        return board.main_browser(a) if a.browser else board.main(cases, a)

    entries = keyboard_mock.load_vault(a.vault)
    results = []
    with Servers() as servers:
        for c in cases:
            if c.get("backends") and "mock" not in c["backends"]:
                r = Result(c)
                r.status, r.notes = "skip", [c.get("skip_reason", "not on this backend")]
            else:
                try:
                    if c.get("catalog_error"):
                        raise ValueError(c["catalog_error"])
                    r = run_flow_case(c, servers, a.verbose) if c.get("flow") else \
                        run_mock_case(c, servers, entries, a.vault, a.llm, a.verbose, a.screens)
                except Exception as e:     # a crash is a failed case, the others still run
                    r = Result(c)
                    r.fail("harness/agent crashed: %s: %s" % (type(e).__name__, e))
            if c["id"] in PENDING and r.status in ("FAIL", "pass"):
                if r.status == "FAIL":     # expected failure: still run, reported with its reason
                    r.status = "xfail"
                    r.notes.insert(0, PENDING[c["id"]])
                else:
                    r.status = "XPASS"
                    where = "the case is generated: fix the catalog/vault" if c.get("site") else \
                        "remove it from 'pending' in host/e2e/cases.json"
                    r.notes.insert(0, "passes now: %s (%s)" % (where, PENDING[c["id"]]))
            results.append(r)
            mark = {"pass": "ok  ", "FAIL": "FAIL", "skip": "skip", "xfail": "xfail", "XPASS": "XPASS"}[r.status]
            print("%s %-30s %-10s %5d ms" % (mark, r.id, r.group, r.ms))
            for p in (r.problems if (a.verbose or r.status != "xfail") else []):
                print("       - " + p)
            for nline in r.notes if (a.verbose or r.status != "pass") else []:
                print("       · " + nline)

    n = {s: sum(1 for r in results if r.status == s) for s in ("pass", "FAIL", "skip", "xfail", "XPASS")}
    print("\nE2E (mock%s): %d passed, %d failed, %d skipped, %d expected-fail (pending), %d XPASS" % (
        ", llm" if a.llm else ", rules only", n["pass"], n["FAIL"], n["skip"], n["xfail"], n["XPASS"]))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"backend": a.backend, "llm": bool(a.llm), "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
                       "summary": n, "results": [vars(r) for r in results]}, f, indent=1, default=str)
    return 1 if n["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
