#!/usr/bin/env python3
"""Real-browser end-to-end case (runs ON the uConsole, desktop session environment).

The real agent (`run_fill`: AT-SPI on the active test Firefox, planner, focus guards) drives the
real device; the device types into Firefox for real (no capture, so page scripts see the keys).
Afterwards this script reads the page's *public* fields through AT-SPI (never password fields)
and reports only facts about them: length, and whether the text is part of the synthetic vault
password (computed here from host/demo_vault.json, never printed).

    python3 host/e2e/browser_case.py --entry "Northwind Bank" --public q --public chat

Prints "@@PENDING" when the device asks (the laptop then emulates B4 over the UART console) and
one line "@@RESULT <json>" at the end. Used by `board.py --browser`; can be run by hand with a
finger on B4.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.path.dirname(HERE)
sys.path.insert(0, HOST)

from inkvault_agent import fill  # noqa: E402
from inkvault_agent.link import Device  # noqa: E402
from inkvault_agent.perceive import atspi  # noqa: E402


def close_automount_dialog():
    """The uConsole file manager opens "Removable medium is inserted" every time the board's USB drive
    re-enumerates (flash / reset) and that dialog takes the keyboard from Firefox; while the vault is locked the drive
    has no medium and each reconnect leaves an "Error" dialog ("Error mounting /dev/sda ..."). Test harness only:
    press their Cancel / OK button through AT-SPI. Returns the number of dialogs closed."""
    try:
        import gi
        gi.require_version("Atspi", "2.0")
        from gi.repository import Atspi
    except Exception:                      # noqa: BLE001 - no AT-SPI: nothing to close
        return 0
    desk, closed = Atspi.get_desktop(0), 0
    for i in range(desk.get_child_count()):
        app = desk.get_child_at_index(i)
        if app is None or "pcmanfm" not in (app.get_name() or "").lower():
            continue
        for j in range(app.get_child_count()):
            win = app.get_child_at_index(j)
            title = (win.get_name() or "").lower() if win is not None else ""
            if "removable" in title:
                button = "cancel"
            elif title == "error":
                button = "ok"
            else:
                continue
            stack = [win]
            while stack:
                n = stack.pop()
                try:
                    if n.get_role_name() == "push button" and \
                            (n.get_name() or "").replace("_", "").strip().lower() == button:
                        n.get_action_iface().do_action(0)
                        closed += 1
                        break
                    stack.extend(n.get_child_at_index(k) for k in range(n.get_child_count()))
                except Exception:          # noqa: BLE001 - a node went away while walking
                    continue
    return closed


def load_entries():
    with open(os.path.join(HOST, "demo_vault.json"), encoding="utf-8") as f:
        d = json.load(f)
    return d["entries"] if isinstance(d, dict) else d


def public_field_facts(ids, secret, expected=None):
    """{id: {"len": n, "part_of_secret": bool, "found": bool}} for non-password inputs of the
    active Firefox document. expected: {id: synthetic value} -> also "matches" (a boolean only; the
    text itself is never reported)."""
    expected = expected or {}
    out = {i: {"found": False} for i in ids}
    _, _, _, frame = atspi.find_window("firefox")
    doc, _ = atspi.find_document(frame)
    if doc is None:
        return out
    stack = [doc]
    while stack:
        n = stack.pop()
        role = n.role()
        if role in atspi.FIELD_ROLES:
            hid = n.attrs().get("id", "")
            if hid in out and role != "password text":
                t = n.text() or ""
                out[hid] = {"found": True, "len": len(t),
                            "part_of_secret": bool(t) and bool(secret) and t.rstrip("\n") in secret,
                            "focused": "focused" in n.states()}
                if expected.get(hid) is not None:
                    got, want = t.rstrip("\n"), expected[hid]
                    out[hid]["matches"] = got == want
                    if got != want:            # what kind of difference (never the text itself)
                        out[hid]["case_only"] = got.lower() == want.lower()
                        out[hid]["same_chars"] = sorted(got) == sorted(want)
                        out[hid]["diff_at"] = next((i for i, (x, y) in enumerate(zip(got, want)) if x != y),
                                                   min(len(got), len(want)))
            continue
        stack.extend(c for c in n.children() if c is not None)
    return out


def page_probe(texts=(), focus=None):
    """Active Firefox page: path, title, which of `texts` it shows; optionally focus input `focus`
    (id or name) like the user's click. Never reads input values."""
    import urllib.parse
    _, _, _, frame = atspi.find_window("firefox")
    doc, _ = atspi.find_document(frame)
    if doc is None:
        return {"path": None, "title": atspi.clean(frame.name(), 120), "has": {}, "focused": False}
    seen, stack, target = [], [doc], None
    while stack:
        n = stack.pop()
        role = n.role()
        if role in atspi.FIELD_ROLES:
            if focus and n.attrs().get("id") == focus or (focus and atspi.clean(n.name()) == focus):
                target = n
            continue
        t = n.text() or n.name()            # any text node (status / alert roles included); inputs skipped above
        if t:
            seen.append(t)
        stack.extend(c for c in n.children() if c is not None)
    blob = " ".join(seen)
    out = {"path": urllib.parse.urlsplit(doc.doc_url()).path, "host": urllib.parse.urlsplit(doc.doc_url()).hostname,
           "title": atspi.clean(doc.name(), 120),
           "has": {t: t in blob for t in texts}, "focused": False}
    if target is not None:
        target.grab_focus()
        import time as _t
        _t.sleep(0.3)
        out["focused"] = "focused" in target.states()
    return out


def owner_click(text):
    """TEST HARNESS ONLY: press the button/link whose name contains `text` in the active Firefox page
    through its AT-SPI action — the owner's click. The agent itself never clicks (product rule)."""
    _, _, _, frame = atspi.find_window("firefox")
    doc, _ = atspi.find_document(frame)
    if doc is None:
        return False
    stack = [doc]
    while stack:
        n = stack.pop()
        role = n.role()
        if role in ("push button", "link") and text.lower() in atspi.clean(n.name()).lower():
            try:
                act = n.acc.queryAction()
                act.doAction(0)
                return True
            except Exception:                  # noqa: BLE001
                return False
        if role not in atspi.FIELD_ROLES:
            stack.extend(c for c in n.children() if c is not None)
    return False


def run_flow_here(clicks, pre_click=None):
    """flow.FlowRunner with the real device; `clicks` = {path: [text, after_s]} owner clicks (emulated)."""
    import time as _t
    import urllib.parse
    from inkvault_agent import flow as flowmod
    entries = load_entries()
    titles = [e["title"] for e in entries if e.get("type") != "identity"]
    log = []

    def say(msg):
        log.append(msg)
        print("@@LOG " + msg, flush=True)

    if pre_click:
        ok = owner_click(pre_click)
        say("owner click (emulated) before the hotkey: %r %s" % (pre_click, "ok" if ok else "NOT FOUND"))
        _t.sleep(3.0)
    dev = Device.open()
    real_begin = dev.fill_begin

    def fill_begin(plan, on_pending=None, **kw):
        def pending():
            print("@@PENDING", flush=True)      # the laptop presses B4 on the UART
            if on_pending:
                on_pending()
        return real_begin(plan, on_pending=pending, **kw)

    dev.fill_begin = fill_begin
    seen, done = {}, set()

    def sleep(d):
        _t.sleep(d)
        try:
            pg = page_probe()
        except Exception:                      # noqa: BLE001
            return
        path = pg.get("path")
        seen.setdefault(path, _t.monotonic())
        rule = clicks.get(path or "")
        if rule and path not in done and _t.monotonic() - seen[path] >= float(rule[1]):
            done.add(path)
            ok = owner_click(rule[0])
            say("owner click (emulated) on %s: %r %s" % (path, rule[0], "ok" if ok else "NOT FOUND"))

    try:
        runner = flowmod.FlowRunner(dev, {"app": "firefox", "llm": False, "out": say, "known_titles": titles},
                                    sleep=sleep)
        res = runner.run()
    finally:
        dev.close()
    final = page_probe()
    out = {"status": res.status, "message": res.message, "confirmations": res.confirmations, "grant": getattr(res, "grant", ""),
           "domains": res.domains, "steps": [{"kind": x.kind, "domain": x.domain, "action": x.action,
                                              "typed": x.typed} for x in res.steps],
           "final": final, "log": log}
    blob = json.dumps(out)
    for e in entries:
        for sec in (e.get("password"), (e.get("totp") or {}).get("secret")):
            if sec and sec in blob:
                return {"status": "LEAK", "message": "a secret appeared in the flow output"}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--flow", action="store_true", help="run a multi-step sign-in (flow.FlowRunner) with the device")
    ap.add_argument("--click", action="append", default=[], metavar="PATH=TEXT@SECONDS",
                    help="--flow: emulated owner click on that page, e.g. /flow/trust=Not now@3")
    ap.add_argument("--pre-click", help="--flow: emulated owner click before the hotkey (e.g. an SSO button)")
    ap.add_argument("--probe", action="store_true", help="only report the page (path, title, texts)")
    ap.add_argument("--text", action="append", default=[], help="--probe: text the page should show")
    ap.add_argument("--focus", help="--probe: focus this input (id or accessible name), like a click")
    ap.add_argument("--entry", help="vault entry title the page belongs to")
    ap.add_argument("--public", action="append", default=[],
                    help="id of a public field to inspect; id=TYPE also checks that it holds the synthetic "
                         "value of that field type (e.g. exp-year=cc_exp_year; reported as a boolean)")
    ap.add_argument("--llm", help="llama-server URL (default: rules only)")
    ap.add_argument("--close-dialogs", action="store_true",
                    help="only close the file manager's 'Removable medium' and 'Error' (mounting) dialogs")
    a = ap.parse_args()
    n = close_automount_dialog()           # before every case: the dialog would hold the keyboard
    if n:
        print("@@LOG closed %d file manager dialog(s) (test harness)" % n, flush=True)
        import time
        time.sleep(1.0)
    if a.close_dialogs:
        print("@@CLOSED %d" % n, flush=True)
        return
    if a.probe:
        print("@@PAGE " + json.dumps(page_probe(a.text, a.focus)), flush=True)
        return
    if a.flow:
        clicks = {}
        for c in a.click:
            path, rest = c.split("=", 1)
            text, _, secs = rest.rpartition("@")
            clicks[path] = [text, float(secs or 2)]
        print("@@RESULT " + json.dumps(run_flow_here(clicks, a.pre_click)), flush=True)
        return
    if not a.entry:
        ap.error("--entry is required for a fill")

    entries = load_entries()
    entry = next(e for e in entries if e.get("title") == a.entry)
    titles = [e["title"] for e in entries if e.get("type") != "identity"]
    lines = []

    dev = Device.open()
    real_begin = dev.fill_begin

    def fill_begin(plan, on_pending=None):
        print("@@PENDING", flush=True)
        return real_begin(plan, on_pending=on_pending)

    dev.fill_begin = fill_begin
    try:
        res = fill.run_fill(dev, delay=0, options={"app": "firefox", "llm": bool(a.llm), "llm_url": a.llm,
                                                   "out": lines.append, "known_titles": titles})
    finally:
        dev.close()
    ids, expected = [], {}
    for spec in a.public:
        fid, _, ftype = spec.partition("=")
        ids.append(fid)
        if ftype and ftype not in ("empty", "totp", "password"):
            import keyboard_mock                      # host/e2e: synthetic values of the demo vault
            code = keyboard_mock.wire.FIELD_TYPES.get(ftype)
            if code is not None:
                expected[fid] = keyboard_mock.value_for(entry, code, None)
    facts = public_field_facts(ids, entry.get("password", ""), expected)
    result = {"status": res.status, "message": res.message, "typed": res.typed, "skipped": res.skipped,
              "reason": res.reason, "types": [f["type"] for f in (res.plan or {}).get("fields", [])],
              "page": {k: (res.plan or {}).get("page", {}).get(k) for k in ("kind", "looks_like", "phishing")},
              "public": facts, "log": lines}
    blob = json.dumps(result)
    for s in (entry.get("password"), (entry.get("totp") or {}).get("secret")):
        if s and s in blob:
            result = {"status": "LEAK", "message": "a secret appeared in the agent output"}
    print("@@RESULT " + json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
