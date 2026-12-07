#!/usr/bin/env python3
"""Demo rehearsal on the real hardware: the five demo steps exactly as at the table.

The fill is started the way the hotkey Ctrl+Alt+P starts it (`python3 -m inkvault_app fill` on the
uConsole, handled by inkvaultd); the laptop's UART console is the operator's thumb (B4 when the
device shows the request, the manual-mode button path for step 5); the result is read from inkvaultd's
fill history and from the page in the test Firefox (path, title, texts; never input values).
Per step it reports the times a judge or the camera would see.

Needs: board + uconsole locks held by IV_LOCK_OWNER (lock holder name, default qa), `host/tools/uconsole.sh demo-ready`
done (READY), the debug build (UART console with press/long), the vault unlocked.
Laptop mode (PI_HOST=local, see board.py): board lock only, the laptop's test Firefox, the demo server started here,
the laptop's inkvaultd handles the hotkey fills (step 5 only disconnects it, never stops it).

    IV_LOCK_OWNER=qa [IV_PIN=…] python3 host/e2e/rehearsal.py [-k step3|ccid] [--ccid auto|on|off] [--json r1.json]

With a CCID=ON build the smart-card steps run at the end: a PIV signature refused with B1,
one that times out (device 60 s), one allowed and verified, the card absent after `ui lock` (IV_PIN unlocks again).
"""
import argparse
import json
import os
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

import board  # noqa: E402

UCONSOLE_SH = os.path.join(ROOT, "host", "tools", "uconsole.sh")
MANUAL = False      # --manual: DEMO=1 build, the owner presses every button (fixed order, see DEMO_SCRIPT RC rehearsal)


def say(msg):
    print("       >> OPERATOR: " + msg, flush=True)
DEMO = "http://%s:8800%s"


def remote(cmd, timeout=60):
    r = subprocess.run(board.SSH + ["%s; cd $HOME/%s/host && %s" % (board.DESK_ENV, board.PI_DIR, cmd)],
                       capture_output=True, text=True, timeout=timeout)
    return r.stdout + r.stderr


def probe(texts=(), focus=None):
    args = "".join(" --text %s" % shlex.quote(t) for t in texts) + (" --focus %s" % shlex.quote(focus) if focus else "")
    out = remote("python3 e2e/browser_case.py --probe" + args)
    line = next((x for x in out.splitlines() if x.startswith("@@PAGE ")), None)
    return json.loads(line[7:]) if line else {"error": out.strip()[-200:]}


# -- smart-card mode: refused / timed-out PIV signature, card gone after lock ----------

CCID_RAW = "cd $HOME/%s/firmware/tools && python3 -u ccid_raw.py" % board.PI_DIR


def ccid_interface():
    """CCID interface number of the board (class 0x0B), None = firmware built without CCID."""
    out = subprocess.run(board.SSH + ["lsusb -v -d 1209:0001 2>/dev/null | grep -E 'bInterfaceNumber|bInterfaceClass'"],
                         capture_output=True, text=True, timeout=30).stdout.split("\n")
    num = None
    for ln in out:
        if "bInterfaceNumber" in ln:
            num = int(ln.split()[1])
        elif "bInterfaceClass" in ln and ln.split()[1] == "11":
            return num
    return None


def ccid_raw(args, timeout=30):
    r = subprocess.run(board.SSH + ["%s %s" % (CCID_RAW, args)], capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()


def ccid_sign(uart, iface, answer, timeout=110):
    """One PIV signature request; answer = "long 4" (allow), "press 1" (refuse) or None (let it time out).
    -> (status word or None, seconds until the card answered, output tail)."""
    p = subprocess.Popen(board.SSH + ["%s sign --interface %d" % (CCID_RAW, iface)], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    lines, t_ask, sw, secs = [], None, None, None
    end = time.time() + timeout
    for ln in p.stdout:
        ln = ln.rstrip("\n")
        lines.append(ln)
        if ln.startswith("GENERAL AUTHENTICATE: hold B4"):
            t_ask = time.time()
            if answer and not MANUAL:
                time.sleep(2.5)                 # the operator reads "PIV SIGN #n"
                uart.cmd(answer, 1.6)
            elif MANUAL:
                say({"press 1": "PIV SIGN: press B1 (deny)", "long 4": "PIV SIGN: hold B4 (allow)",
                     None: "PIV SIGN: do NOT touch the device (60 s timeout)"}[answer])
        elif ln.startswith("GENERAL AUTHENTICATE ") and " after " in ln:
            sw = ln.split()[2]
            secs = float(ln.split(" after ")[1].split()[0])
        if time.time() > end:
            p.kill()
            break
    p.wait()
    return sw, secs, lines


def ccid_steps(uart):
    """(1) card present while unlocked, (2) a signature refused with B1 -> not 9000, (3) a signature nobody
    answers -> not 9000 after the device's 60 s timeout, (4) one allowed signature verifies, (5) lock -> card absent,
    unlock -> present again. Needs a key in slot 9A (made on the device with `ccid gen`, never imported)."""
    res = []
    iface = ccid_interface()
    if iface is None:
        print("skip  ccid                   firmware without the CCID interface (CCID=OFF build)")
        return res

    # pcscd (socket-activated, --auto-exit) claims the CCID interface while any PC/SC client runs; the raw steps
    # need it gone. It exits ~60 s after its last client; ccid_raw.py also retries a busy interface.
    for _ in range(40):
        st = subprocess.run(board.SSH + ["systemctl is-active pcscd 2>/dev/null || true"], capture_output=True,
                            text=True, timeout=20).stdout.strip()
        if st != "active":
            break
        time.sleep(3.0)
    else:
        print("       · pcscd still active after 120 s (a PC/SC client is running?) - ccid_raw will wait for it")

    def rec(name, ok, detail):
        res.append({"step": name, "ok": ok, "detail": detail})
        print("%s %-24s %s" % ("ok  " if ok else "FAIL", name, detail))

    rc, out = ccid_raw("status --interface %d" % iface)
    rec("ccid_present", "present" in out, out.splitlines()[-1] if out else "no answer")
    rc, out = ccid_raw("apdu --interface %d 00A4040009A00000030800001000 00CB3FFF055C035FC10500" % iface)
    last = out.splitlines()[-1] if out else ""
    if not last.endswith("9000"):
        print("       · no key in slot 9A: `ccid gen` on the device (hold B4) - the demo key is made on the device")
        uart.cmd("ccid gen", 1.0)
        time.sleep(1.5)
        if MANUAL:
            say("REPLACE PIV KEY?: hold B4")
            time.sleep(15.0)
        else:
            uart.cmd("long 4", 1.6)
        time.sleep(4.0)
    sw, secs, lines = ccid_sign(uart, iface, "press 1")
    rec("ccid_sign_refused", sw not in (None, "9000"), "B1 -> %s after %s s" % (sw, secs))
    time.sleep(3.0)
    sw, secs, lines = ccid_sign(uart, iface, None)
    rec("ccid_sign_timeout", sw not in (None, "9000") and (secs or 0) >= 55, "no answer -> %s after %s s" % (sw, secs))
    time.sleep(3.0)
    sw, secs, lines = ccid_sign(uart, iface, "long 4")
    rec("ccid_sign_allowed", sw == "9000" and any("VERIFIED" in x for x in lines),
        "B4 -> %s after %s s%s" % (sw, secs, ", signature verified" if any("VERIFIED" in x for x in lines) else ""))
    if MANUAL:
        say("lock the device now (menu -> lock)")
        for _ in range(30):
            rc, out = ccid_raw("status --interface %d" % iface)
            if "ABSENT" in out:
                break
            time.sleep(2.0)
    else:
        uart.cmd("ui lock", 1.0)
        time.sleep(3.0)
        rc, out = ccid_raw("status --interface %d" % iface)
    rec("ccid_absent_locked", "ABSENT" in out, out.splitlines()[-1] if out else "no answer")
    if MANUAL:
        say("unlock the device with the PIN")
        for _ in range(45):
            rc, out = ccid_raw("status --interface %d" % iface)
            if "present" in out:
                break
            time.sleep(2.0)
        rec("ccid_present_again", "present" in out, out.splitlines()[-1] if out else "no answer")
        return res
    pin = os.environ.get("IV_PIN")
    if pin:
        uart.cmd("press 4", 1.5)
        subprocess.run([sys.executable, os.path.join(ROOT, "firmware", "tools", "ui_pin.py"), pin],
                       capture_output=True, timeout=120)
        time.sleep(3.0)
        rc, out = ccid_raw("status --interface %d" % iface)
        rec("ccid_present_again", "present" in out, out.splitlines()[-1] if out else "no answer")
    else:
        print("       · IV_PIN not set: the vault stays locked - unlock it on the device")
    return res


def open_tab(host, path):
    if board.LOCAL:                             # laptop mode: this computer's own test Firefox profile
        board.open_firefox(DEMO % (host, path))
    else:
        subprocess.run([UCONSOLE_SH, "firefox", DEMO % (host, path)], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
    time.sleep(3.0)
    probe()                                     # warm the accessibility tree (first read is incomplete)


def daemon_fills():
    out = remote("python3 -m inkvault_app status")
    try:
        return json.loads(out[out.index("{"):]).get("fills", [])
    except (ValueError, json.JSONDecodeError):
        return None


class Log:
    def __init__(self):
        self.uart = ""

    def add(self, text):
        self.uart += text

    def refreshes(self):
        return {"fast": self.uart.count("fast refresh"), "full": self.uart.count("full refresh")}


def owner_clicks(rules, done):
    """Emulated owner click (test harness only): {path: text} on the visible page, once per path."""
    pg = probe()
    path = pg.get("path")
    if path in rules and path not in done:
        done.add(path)
        if MANUAL:
            say("click %r on the page" % rules[path])
        else:
            remote("python3 -c %s" % shlex.quote("import sys; sys.path.insert(0, 'e2e'); import browser_case as b; "
                                                "print(b.owner_click(%r))" % rules[path]))


def agent_fill(uart, approve=True, timeout=75, clicks=None):
    """Trigger inkvaultd's fill (what Ctrl+Alt+P runs), press B4 when the device asks."""
    before = daemon_fills()
    n0 = len(before or [])
    log = Log()
    t0 = time.monotonic()
    out = remote("python3 -m inkvault_app fill")
    t_ask = t_press = None
    end = t0 + (timeout if not MANUAL else max(timeout, 150))
    holds, asking = 0, False
    if MANUAL:
        say("hold B4 on every request now" if approve else "nothing to press (must be BLOCKED)")
    clicked_m = set()
    while MANUAL and time.monotonic() < end:     # no console buttons: only inkvaultd's history tells the result
        if clicks:
            owner_clicks(clicks, clicked_m)
        fills = daemon_fills()
        if fills is not None and len(fills) > n0:
            res = fills[-1]
            res.update(t_total_s=round(time.monotonic() - t0, 1), holds="owner", trigger=out.strip()[-80:])
            return res
        time.sleep(0.8)
    clicked, last_probe = set(), 0.0
    while time.monotonic() < end:
        if clicks and time.monotonic() - last_probe > 3.0:
            last_probe = time.monotonic()
            owner_clicks(clicks, clicked)
        st = uart.cmd("fill", 0.4)
        log.add(st)
        waiting = "waiting for the owner" in st
        if waiting and not asking:              # a new request on the device (a flow may ask per page)
            asking = True
            if t_ask is None:
                t_ask = time.monotonic() - t0
            time.sleep(1.2)                     # the operator reads the request
            log.add(uart.cmd("long 4" if approve else "press 1", 1.6))
            holds += 1
            if t_press is None:
                t_press = time.monotonic() - t0
            continue
        if not waiting:
            asking = False
        fills = daemon_fills()
        if fills is not None and len(fills) > n0:
            res = fills[-1]
            res.update(t_total_s=round(time.monotonic() - t0, 1), t_request_s=t_ask and round(t_ask, 1), holds=holds,
                       t_press_s=t_press and round(t_press, 1), trigger=out.strip()[-80:], epd=log.refreshes())
            return res
        time.sleep(0.4)
    return {"status": "timeout", "trigger": out.strip()[-120:], "t_request_s": t_ask, "holds": holds,
            "epd": log.refreshes()}


APP_OFF = "python3 -m inkvault_app ctl disconnect" if board.LOCAL else "systemctl --user stop inkvaultd"
APP_ON = "python3 -m inkvault_app ctl connect" if board.LOCAL else "systemctl --user start inkvaultd"


def manual_step(uart, entries, title="DevHub"):
    """Step 5: agent stopped, the device alone: entry list -> B4 OPEN -> B4 TYPE -> B4 TYPE.
    Laptop mode: the desktop app only lets go of the device (ctl disconnect), it is never stopped."""
    remote(APP_OFF)
    open_tab("devhub.localhost", "/")
    p = probe(focus="Username or email address")  # the operator clicks into the user field
    if MANUAL:
        say("agent stopped: on the device open DevHub -> TYPE (user TAB pass ENTER) -> B4")
        t0, after = time.monotonic(), {}
        while time.monotonic() - t0 < 120:
            after = probe(texts=["Signed in."])
            if after.get("path") == "/dashboard":
                break
            time.sleep(2.0)
        remote(APP_ON)
        return {"status": "done" if after.get("path") == "/dashboard" else "error", "focused_before": p.get("focused"),
                "t_menu_s": round(time.monotonic() - t0, 1), "page": after, "epd": {}}
    ids = board.device_entry_ids(uart)
    order = sorted(ids.values())
    t0 = time.monotonic()
    log = Log()
    log.add(uart.cmd("ui open %d" % ids[title], 0.5))
    time.sleep(4.0)
    seq = [1, 1] + [1] * len(order) + [2] * order.index(ids[title]) + [4, 4]
    for b in seq:
        log.add(uart.cmd("press %d" % b, 1.6))
    t_type = time.monotonic() - t0
    log.add(uart.cmd("press 4", 0.3))           # TYPE -> 3 s countdown -> typed
    time.sleep(8.0)
    after = probe(texts=["Signed in."])
    remote(APP_ON)
    return {"status": "done" if after.get("path") == "/dashboard" else "error", "focused_before": p.get("focused"),
            "t_menu_s": round(t_type, 1), "page": after, "epd": log.refreshes()}


STEPS = [
    ("step1_devhub", "devhub.localhost", "/", [{"expect": "done", "path": "/dashboard", "text": "Signed in."}]),
    # With flows (inkvaultd default) ONE hotkey signs in through the 2FA page: part 1 then ends on /account
    # and part 2 is skipped ("done_at"); without flows each page is its own hotkey.
    ("step2_northwind_2fa", "northwind-bank.localhost", "/", [{"expect": "done", "path": "/2fa",
                                                               "done_at": "/account"},
                                                              {"expect": "done", "path": "/account",
                                                               "text": "You are signed in."}]),
    ("step3_lookalike", "northwind-bank-login.localhost", "/", [{"expect": "blocked", "path": "/"}]),
    ("step4_checkout", "eshop.localhost", "/checkout", [{"expect": "done", "path": "/checkout"}]),
]
# Payment card (optional, --card): the payment card on the shop's payment page - one hold, CVV left to the owner, no Pay
CARD_STEP = ("step6_card", "eshop.localhost", "/checkout/payment", [{"expect": "done", "path": "/checkout/payment"}])
# multi-step sign-in (optional, --flow): identifier -> password -> 2FA -> "trust this browser?" (owner: Not now)
FLOW_STEP = ("step7_flow", "northwind-bank.localhost", "/flow/signin",
             [{"expect": "done", "path": "/account", "clicks": {"/flow/trust": "Not now"}}])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("-k", help="only steps whose name contains this")
    ap.add_argument("--json", help="write the results here")
    ap.add_argument("--manual", action="store_true",
                    help="DEMO=1 build: no console buttons, the owner presses (fixed order, release-candidate rehearsal)")
    ap.add_argument("--flow", action="store_true", help="add the multi-step sign-in step (Northwind /flow/signin)")
    ap.add_argument("--card", action="store_true", help="add the payment-card step (eshop /checkout/payment)")
    ap.add_argument("--ccid", choices=["auto", "on", "off"], default="auto",
                    help="smart-card steps: auto = when the firmware has the CCID interface")
    a = ap.parse_args()
    global MANUAL
    MANUAL = a.manual
    board.require_lock(os.environ.get("IV_LOCK_OWNER", "qa"))
    server = None
    if board.LOCAL:                             # laptop mode: the demo sites on :8800 (started here if needed)
        import socket
        with socket.socket() as so:
            if so.connect_ex(("127.0.0.1", 8800)) != 0:
                server = subprocess.Popen([sys.executable, os.path.join(ROOT, "demo", "server.py")],
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                time.sleep(1.5)
    import keyboard_mock
    entries = keyboard_mock.load_vault(keyboard_mock.DEFAULT_VAULT)
    uart = board.Uart()
    results = []
    try:
        info = uart.cmd("info", 0.8)
        print("device:", next((x.strip() for x in info.splitlines() if "InkVault v" in x), "?"))
        print("epd:", " ".join(uart.cmd("epd auto off", 0.8).split())[-60:])
        for name, host, path, fills in STEPS + ([CARD_STEP] if a.card else []) + ([FLOW_STEP] if a.flow else []):
            if a.k and a.k not in name:
                continue
            open_tab(host, path)
            for i, exp in enumerate(fills, 1):
                r = agent_fill(uart, approve=exp["expect"] != "blocked", clicks=exp.get("clicks"))
                pg = probe(texts=[exp["text"]] if exp.get("text") else [])
                whole = exp.get("done_at") and pg.get("path") == exp["done_at"]
                ok = r.get("status") == exp["expect"] and (pg.get("path") == exp["path"] or whole) and \
                    all((pg.get("has") or {}).values())
                r.update(step=name, part=i, page=pg, ok=ok)
                results.append(r)
                print("%s %-22s part %d: %-8s holds %s, request %ss, total %ss, page %s %s, e-paper %s%s" % (
                    "ok  " if ok else "FAIL", name, i, r.get("status"), r.get("holds"), r.get("t_request_s"),
                    r.get("t_total_s"),
                    pg.get("path"), pg.get("has") or "", r.get("epd"),
                    "" if ok else " — " + str(r.get("message") or r.get("trigger"))[:120]))
                time.sleep(2.0)
                if ok and whole:
                    print("       · one hotkey signed in through all pages (flow): remaining parts skipped")
                    break
        if not a.k or "step5" in a.k:
            r = manual_step(uart, entries)
            r.update(step="step5_manual", ok=r["status"] == "done" and r["page"].get("has", {}).get("Signed in."))
            results.append(r)
            print("%s %-22s        : %-8s menu %ss (+3 s countdown), page %s %s, e-paper %s" % (
                "ok  " if r["ok"] else "FAIL", "step5_manual", r["status"], r["t_menu_s"], r["page"].get("path"),
                r["page"].get("has"), r["epd"]))
        if a.ccid != "off" and (not a.k or "ccid" in a.k):
            for c in ccid_steps(uart):
                results.append(c)
    finally:
        uart.close()
        if server:
            server.terminate()
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=1, default=str)
    bad = [r for r in results if not r.get("ok")]
    print("\nREHEARSAL: %d/%d parts ok" % (len(results) - len(bad), len(results)))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
