#!/usr/bin/env python3
"""Paced, camera-friendly demo run on the real device for the automated demo video.

The laptop board (debug build: the ST-LINK console emulates B4) and one clean test Firefox window on this
computer. Each step starts the fill the way the hotkey Ctrl+Alt+P does (`python3 -m inkvault_app fill`,
handled by the running inkvaultd), so the recording shows the real product path.

    IV_LOCK_OWNER=qa python3 host/e2e/video_run.py                  # screencast + all steps
    IV_LOCK_OWNER=qa python3 host/e2e/video_run.py --only phish     # one step (login 2fa phish card flow app)
    IV_LOCK_OWNER=qa python3 host/e2e/video_run.py --no-screencast  # the screen is recorded separately
    IV_LOCK_OWNER=qa python3 host/e2e/video_run.py --dry            # print the plan, touch nothing

On a wlroots desktop (the uConsole's labwc) use IV_SCREENCAST=host/e2e/screencast_grim.py; then
host/e2e/video_compose.py renders the final video from the output folder (screen + e-paper + captions).

Output in $IV_VIDEO_OUT (default: the local video work folder, git-ignored):
  screen.webm + screen.json   GNOME Shell screencast ($IV_SCREENCAST, the local screencast tool), {start, stop} epoch s
  fb/<NN>_<step>_<event>.png  the e-paper frame buffer at each key moment (scale 3)
  events.jsonl                one line per event: {"t": epoch after the fb dump (or the event), "t_cmd": epoch the
                              UI action was sent, "step", "event", "png" (or null), ...}
Events per step: idle (fb, before the hotkey) · hotkey · request (fb, before B4) · hold (the long-press sent) ·
done (fb, after typing) or blocked (fb) · owner_click (flow) · result (page path; no fb).
The fb dump pauses the device's console for ~1-2 s, so it is never taken while the device types.

Pacing: 1.5 s still before each hotkey, >= 1.5 s on the request screen before B4, >= 2 s after the result, the
look-alike BLOCKED screen held 3 s. Steps: login DevHub · 2fa Northwind (one hold) · phish look-alike BLOCKED ·
card checkout (CVV left to the owner, Pay never pressed) · flow multi-step sign-in (owner clicks "Not now") ·
app (the inkvaultd window: device, vault, history, settings).

Each step first checks that the active keyboard layout is US (the device types as a US keyboard).
Needs: the board lock (IV_LOCK_OWNER), the vault unlocked BEFORE the recording (no PIN on camera; with IV_PIN set
the run unlocks it on the console first, only while all 3 attempts are left), inkvaultd
running, an idle laptop with nothing else on screen (the fill acts on the active window; the test Firefox starts
as a new window so it has the focus). Synthetic data only: demo sites on localhost, the demo vault, the published
test card.
"""
import argparse
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [HERE, os.path.dirname(HERE), os.path.join(ROOT, "firmware", "tools")]
os.environ.setdefault("PI_HOST", "local")          # laptop mode of board.py (must be set before the import)

import board  # noqa: E402
import rehearsal  # noqa: E402

# local, git-ignored video work folder and screencast tool (override with IV_VIDEO_OUT / IV_SCREENCAST)
OUT = os.environ.get("IV_VIDEO_OUT") or os.path.join(ROOT, "host", "e2e", "build", "video")
SCREENCAST = os.environ.get("IV_SCREENCAST")       # a screencast script: <out.webm> [--area x,y,w,h]
STILL_S, REQUEST_S, AFTER_S, HERO_S, TAB_S = 1.5, 1.6, 2.0, 3.0, 1.0
STEPS = [
    {"step": "login", "url": "http://devhub.localhost:8800/", "expect": "done", "final_path": "/dashboard"},
    {"step": "2fa", "url": "http://northwind-bank.localhost:8800/", "expect": "done", "final_path": "/account"},
    {"step": "phish", "url": "http://northwind-bank-login.localhost:8800/", "expect": "blocked", "final_path": "/"},
    {"step": "card", "url": "http://eshop.localhost:8800/checkout/payment", "expect": "done",
     "final_path": "/checkout/payment"},
    {"step": "flow", "url": "http://northwind-bank.localhost:8800/flow/signin", "expect": "done",
     "final_path": "/account", "clicks": {"/flow/trust": "Not now"}},
]
APP_VIEWS = ["device", "vault", "history", "settings"]


class Run:
    def __init__(self):
        self.n = 0
        self.uart = None
        self.log = open(os.path.join(OUT, "events.jsonl"), "a", encoding="utf-8")

    def event(self, step, event, png=None, t_cmd=None, **extra):
        ev = dict(t=round(time.time(), 3), t_cmd=round(t_cmd if t_cmd else time.time(), 3), step=step,
                  event=event, png=png, **extra)
        self.log.write(json.dumps(ev) + "\n")
        self.log.flush()
        print("%s  %-6s %-12s %s %s" % (time.strftime("%H:%M:%S"), step, event, png or "", extra or ""), flush=True)

    def fb(self, step, event, t_cmd=None, **extra):
        """Dump the frame buffer through the console (our port is closed for the dump), save it, log the event."""
        import fb_png                                # firmware/tools: read_fb / render
        self.n += 1
        rel = "fb/%02d_%s_%s.png" % (self.n, step, event)
        t_cmd = t_cmd or time.time()
        port = board.UART
        if self.uart:
            self.uart.close()
        try:
            bw, red, band = fb_png.read_fb(port, [], 0.0)
            fb_png.render(bw, red, 3, band).save(os.path.join(OUT, rel))
        except SystemExit as e:                      # incomplete dump: log the event without a picture
            rel = None
            extra["fb_error"] = str(e)
        finally:
            self.uart = board.Uart()
        self.event(step, event, png=rel, t_cmd=t_cmd, **extra)

    def fill(self, spec, timeout=90):
        step = spec["step"]
        n0 = len(rehearsal.daemon_fills() or [])
        t = time.time()
        rehearsal.remote("python3 -m inkvault_app fill")
        self.event(step, "hotkey", t_cmd=t)
        end = time.monotonic() + timeout
        asking, holds, clicked, last_click = False, 0, set(), 0.0
        while time.monotonic() < end:
            if spec.get("clicks") and time.monotonic() - last_click > 2.5:
                last_click = time.monotonic()
                path = rehearsal.probe().get("path")
                if path in spec["clicks"] and path not in clicked:
                    time.sleep(AFTER_S)               # the viewer reads "Trust this browser?"
                    clicked.add(path)
                    t = time.time()
                    rehearsal.remote("python3 -c %s" % shlex.quote(
                        "import sys; sys.path.insert(0, 'e2e'); import browser_case as b; print(b.owner_click(%r))"
                        % spec["clicks"][path]))
                    self.event(step, "owner_click", t_cmd=t, text=spec["clicks"][path], page=path)
            st = self.uart.cmd("fill", 0.4)
            waiting = "waiting for the owner" in st
            if waiting and not asking:
                asking = True
                t_ask = time.time()
                time.sleep(0.8)                       # the e-paper finishes its refresh
                self.fb(step, "request", t_cmd=t_ask)
                time.sleep(REQUEST_S)                 # the viewer reads the request
                t = time.time()
                self.uart.cmd("long 4", 1.6)
                self.event(step, "hold", t_cmd=t)
                holds += 1
                continue
            if not waiting:
                asking = False
            fills = rehearsal.daemon_fills()
            if fills is not None and len(fills) > n0:
                res = fills[-1]
                res["holds"] = holds
                return res
            time.sleep(0.4)
        return {"status": "timeout", "holds": holds}

    @staticmethod
    def layout_us():
        """The device types as a US keyboard: under another active layout the text comes out wrong (and the demo
        sites accept any value). GNOME: the first entry of input-sources mru-sources is the active layout; an empty list
        (or no GNOME, e.g. labwc with the default XKB layout) counts as US."""
        r = subprocess.run(["gsettings", "get", "org.gnome.desktop.input-sources", "mru-sources"],
                           capture_output=True, text=True)
        out = r.stdout.strip()
        out = out[len("@a(ss)"):].strip() if out.startswith("@a(ss)") else out     # typed empty list: "@a(ss) []"
        first = out.strip("[]").split("),")[0].strip() if r.returncode == 0 else ""
        return (not first) or "'us'" in first, first

    def step(self, spec, fresh=False):
        step = spec["step"]
        ok, active = self.layout_us()
        if not ok:
            self.event(step, "layout_not_us", active=active)
            print("       !! the active keyboard layout is not US (%s): switch it and re-shoot this step" % active)
            return False
        if fresh:
            os.environ["IV_E2E_FRESH_WINDOW"] = "1"
        board.open_firefox(spec["url"])
        os.environ.pop("IV_E2E_FRESH_WINDOW", None)
        time.sleep(TAB_S)
        rehearsal.probe()                             # warm the accessibility tree
        self.fb(step, "idle")
        time.sleep(STILL_S)
        res = self.fill(spec)
        if res.get("status") == "not_active":         # something else took the focus: once more in a new window
            self.event(step, "retry_new_window")
            return self.step(spec, fresh=True)
        time.sleep(0.8)
        self.fb(step, "blocked" if res.get("status") == "blocked" else "done", status=res.get("status"))
        pg = rehearsal.probe()
        ok = res.get("status") == spec["expect"] and pg.get("path") == spec["final_path"]
        self.event(step, "result", status=res.get("status"), page=pg.get("path"), holds=res.get("holds"), ok=ok)
        time.sleep(HERO_S if step == "phish" else AFTER_S)
        return ok

    @staticmethod
    def app_windows():
        out = rehearsal.remote("python3 -m inkvault_app ctl status")
        try:
            return int(json.loads(out[out.index("{"):])["daemon"].get("ui_windows", 0))
        except (ValueError, KeyError, TypeError):
            return 0

    def app_views(self):
        """The app window starts behind the test Firefox (a compositor like labwc does not raise new windows), and the
        Firefox closes only once the window is connected: the desktop itself never shows on camera."""
        for i, view in enumerate(APP_VIEWS):
            t = time.time()
            n0 = self.app_windows()                   # may still count a window closed a moment ago
            out = rehearsal.remote("python3 -m inkvault_app ctl open %s" % view)
            if i == 0:
                if "opened" in out:                   # a new window can take 20 s to start on an ARM computer
                    end, low = time.monotonic() + 60, n0
                    while time.monotonic() < end:
                        n = self.app_windows()
                        low = min(low, n)
                        if n > low or (n and n > n0):  # a new event stream (the stale one may drop first)
                            break
                        time.sleep(1.0)
                    time.sleep(3.0)                   # its first page renders
                subprocess.run(["pkill", "-f", "--", "--profile " + board.FF_PROFILE], capture_output=True)
                rehearsal.remote("python3 e2e/browser_case.py --close-dialogs")   # file manager leftovers
                time.sleep(1.0)
            self.event("app", "open_" + view, t_cmd=t)
            time.sleep(4.0)
        self.fb("app", "device")


def demo_server():
    with socket.socket() as so:
        if so.connect_ex(("127.0.0.1", 8800)) == 0:
            return None
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "demo", "server.py")],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    return p


def app_window_pids():
    r = subprocess.run(["pgrep", "-f", "--", "common/inkvault/firefox|--class=InkVault"], capture_output=True, text=True)
    return set(r.stdout.split())


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--only", choices=[s["step"] for s in STEPS] + ["app"], help="run only this step")
    ap.add_argument("--no-screencast", action="store_true", help="do not start the GNOME screencast")
    ap.add_argument("--area", help="screencast area X,Y,W,H (default: the whole screen)")
    ap.add_argument("--dry", action="store_true", help="print the plan only")
    ap.add_argument("--keep-window", action="store_true", help="leave the test Firefox open at the end")
    ap.add_argument("--out", help="output folder (default host/e2e/build/video, or $IV_VIDEO_OUT), e.g. for a re-shot step")
    a = ap.parse_args()
    global OUT
    if a.out:
        OUT = os.path.abspath(a.out)
    plan = [s for s in STEPS if not a.only or s["step"] == a.only]
    do_app = not a.only or a.only == "app"
    if a.dry:
        for s in plan:
            print("%-6s %s -> %s, ends on %s%s" % (s["step"], s["url"], s["expect"], s["final_path"],
                                                  ", owner click %s" % s["clicks"] if s.get("clicks") else ""))
        if do_app:
            print("app    " + ", ".join(APP_VIEWS))
        print("output:", os.path.relpath(OUT, ROOT), "| screencast:", "off" if a.no_screencast else "on")
        return 0
    board.require_lock(os.environ.get("IV_LOCK_OWNER", "qa"))
    os.makedirs(os.path.join(OUT, "fb"), exist_ok=True)
    uart = board.Uart()
    if os.environ.get("IV_PIN") and not board.console_unlock(uart):   # before the recording: no PIN on camera
        raise SystemExit("the vault is locked and the console PIN is not usable (an attempt was used)")
    uart.close()
    for _ in range(10):                      # the app sees the unlock within a few seconds
        gate = rehearsal.remote("python3 -m inkvault_app ctl status")
        if '"state": "ok"' in gate:
            break
        time.sleep(2)
    else:
        raise SystemExit("inkvaultd is not ready (gate not ok): unlock the device / start the app first")
    shutil.rmtree(board.FF_PROFILE, ignore_errors=True)       # clean cookies: every site starts signed out
    app_before = app_window_pids()          # the user's own app window stays; the ones this run opens close
    server = demo_server()
    run = Run()
    run.uart = board.Uart()
    if "screen list" not in run.uart.cmd("ui", 0.5):
        run.uart.cmd("press 2", 1.5)                # off the idle screen before the recording starts
    rehearsal.remote("python3 e2e/browser_case.py --close-dialogs")   # no file manager dialogs on camera
    # the test window starts before the recording (a new window gets the focus), so the video starts clean
    board.open_firefox("http://localhost:8800/demo")
    for _ in range(30):                          # a cold Firefox on an ARM computer takes a while: no desktop on camera
        time.sleep(1.0)
        if rehearsal.probe().get("path") == "/demo":
            break
    time.sleep(1.0)
    cast = None
    if not a.no_screencast:
        if not SCREENCAST:
            sys.exit("set IV_SCREENCAST to a screencast script, or run with --no-screencast")
        cmd = [sys.executable, SCREENCAST, os.path.join(OUT, "screen.webm")] + (["--area", a.area] if a.area else [])
        cast = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)
    results = {}
    try:
        info = run.uart.cmd("info", 0.8)
        run.event("setup", "start", build=next((x.strip() for x in info.splitlines() if "InkVault v" in x), "?"))
        for s in plan:
            results[s["step"]] = run.step(s)
        if do_app:
            run.app_views()
            results["app"] = True
        run.event("setup", "end")
    finally:
        if cast:
            time.sleep(1.0)
            cast.send_signal(signal.SIGINT)
            try:
                cast.wait(timeout=600)              # it encodes after the stop (a few minutes on an ARM computer)
            except subprocess.TimeoutExpired:
                cast.kill()
        run.uart.close()
        run.log.close()
        if server:
            server.terminate()
        if not a.keep_window:
            subprocess.run(["pkill", "-f", "--", "--profile " + board.FF_PROFILE], capture_output=True)
        for pid in app_window_pids() - app_before:   # `ctl open <view>` starts a new app window each time
            subprocess.run(["kill", pid], capture_output=True)
    bad = [k for k, v in results.items() if not v]
    print("\nVIDEO RUN: %d/%d steps ok%s — output %s" % (len(results) - len(bad), len(results),
                                                      (" — failed: " + ", ".join(bad)) if bad else "",
                                                      os.path.relpath(OUT, ROOT)))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
