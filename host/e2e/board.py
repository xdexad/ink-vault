"""Board backend of the end-to-end harness: the real device types, the uConsole captures.

Runs on the laptop (ST-LINK UART console = the "finger" on the buttons) and drives the uConsole
over ssh (the board's own USB, CN13, is plugged in there):

  1. the mock backend runs the case first (virtual browser, the agent's real perception and
     planner) and keeps the fill plan of every step;
  2. per step: the plan is copied to the uConsole, `hid_capture.py` grabs the board's keyboard
     there (keys go nowhere else), `python3 -m inkvault_agent.link fill -` sends the plan to
     the device;
  3. when the device asks ("confirm on the device"), the harness emulates the button on the
     laptop's UART console: `long 4` (allow) or `press 1` (refuse);
  4. the captured keystrokes are compared with what the device must type (values from the
     synthetic vault + Tab / Enter from the plan); blocked / no entry / refused must type
     nothing. The capture file is deleted on the uConsole right after reading; values are never
     printed (lengths only).

Needs: the board lock (firmware/tools/board_lock.sh), the vault unlocked with the demo
entries, `firmware/tools` and `host/inkvault_agent/link` on the uConsole (firmware/tools/pi.sh
sync), the rehearsal firmware (UART console with `press`/`long`; the demo build has none).

    python3 host/e2e/run.py --backend board                  # board cases
    python3 host/e2e/run.py --backend board -k devhub -v
Environment: PI_HOST (default xdexad@clockworkpi.local), PI_DIR (default inkvault),
IV_UART (default: the ST-LINK console port, firmware/tools/board_lock.py console_port()).

Laptop mode (PI_HOST=local): the board's own USB and the test Firefox are on this computer. Remote commands
run locally (sh -c), the test Firefox uses its own profile in host/e2e/build/ff-profile (git-ignored), and the
demo server is started on :8800 if nothing listens there. Only the board lock is needed. The desktop app
(inkvaultd) keeps running: it is asked to let go of the device port (`ctl disconnect`) for the run and to take
it back afterwards (`ctl connect`). Hardware-capture cases (hid_capture.py) need /dev/input access and are not
run in this mode; the real-browser flows (--flows) and the site cases are.
"""
import base64
import re
import os
import shlex
import subprocess
import threading
import time

import keyboard_mock

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PI_HOST = os.environ.get("PI_HOST", "xdexad@clockworkpi.local")
LOCAL = PI_HOST == "local"
PI_DIR = os.path.relpath(ROOT, os.path.expanduser("~")) if LOCAL else os.environ.get("PI_DIR", "inkvault")
SSH = ["sh", "-c"] if LOCAL else ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", PI_HOST]
FF_PROFILE = os.path.join(ROOT, "host", "e2e", "build", "ff-profile")
FF_PREFS = ['user_pref("browser.shell.checkDefaultBrowser", false);',
            'user_pref("browser.aboutwelcome.enabled", false);',
            'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
            'user_pref("toolkit.telemetry.enabled", false);',
            'user_pref("signon.rememberSignons", false);',
            'user_pref("browser.newtabpage.enabled", false);',
            'user_pref("browser.startup.homepage_override.mstone", "ignore");',
            'user_pref("accessibility.force_disabled", -1);']


def _console_port():
    import sys
    sys.path.insert(0, os.path.join(ROOT, "firmware", "tools"))
    try:
        from board_lock import console_port
        return console_port()
    except Exception:                  # noqa: BLE001
        return "/dev/ttyACM0"


UART = os.environ.get("IV_UART") or _console_port()
BOARD_GROUPS = {"login", "2fa", "phishing", "owner", "form", "card", "sites"}
WAITING = {}
REASONS = {"refused": 1, "blocked": 2, "no_entry": 3}
KEYS = {"none": "", None: "", "tab": "\t", "enter": "\n"}

REMOTE = r"""
set -u
CAP=$(mktemp /tmp/iv_e2e_cap.XXXXXX)
cd "$HOME/{dir}/firmware/tools"
python3 -u hid_capture.py --idle 90 --wait-device 3 >"$CAP" 2>/dev/null &
CP=$!
sleep 0.6
cd "$HOME/{dir}/host"
python3 -u -m inkvault_agent.link fill /tmp/iv_e2e_plan.json --delay 0.3
RC=$?
sleep 1.5
kill $CP 2>/dev/null; wait $CP 2>/dev/null
echo "@@RC=$RC"
echo "@@CAP=$(base64 -w0 "$CAP")"
rm -f "$CAP" /tmp/iv_e2e_plan.json
"""


def require_lock(role="qa"):
    """The shared hardware lock (firmware/tools/board_lock.sh) must be held by this holder name for the
    board and the uConsole before any board run (this harness talks to the UART directly)."""
    tool = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                        "firmware", "tools", "board_lock.sh")
    if not os.path.exists(tool):
        return
    for res in (("board",) if LOCAL else ("board", "uconsole")):
        r = subprocess.run([tool, "check", role], env=dict(os.environ, RES=res), capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit("board lock: %s is not held by %s — run `RES=%s firmware/tools/board_lock.sh "
                             "acquire %s <reason>` first" % (res, role, res, role))


class Uart:
    """The laptop's ST-LINK UART console: emulated button presses."""

    def __init__(self, port=UART):
        import serial
        self.s = serial.Serial(port, 115200, timeout=0.1)

    def cmd(self, line, wait=0.6):
        self.s.reset_input_buffer()
        self.s.write((line + "\r").encode())
        end, out = time.time() + wait, b""
        while time.time() < end:
            out += self.s.read(4096)
        return out.decode("ascii", "replace")

    def close(self):
        self.s.close()


def _afters(plan):
    """Key after each field as the link CLI sends it: with submit=enter the last field gets none and
    the Enter comes alone from FillSession.submit()."""
    fields = [f for f in plan["fields"] if f["type"] != "other"]
    out = [KEYS.get(f.get("after"), "") for f in fields]
    submit = plan.get("submit") == "enter"
    if submit and out:
        out[-1] = ""
    return fields, out, ("\n" if submit else "")


def expected_stream(plan, entry, code=None):
    """What the board must type for this plan (code: the TOTP code to use for a totp field)."""
    fields, afters, tail = _afters(plan)
    out = ""
    for f, a in zip(fields, afters):
        if f["type"] == "totp" and code is not None:
            v = code
        else:
            v = keyboard_mock.value_for(entry, keyboard_mock.wire.FIELD_TYPES[f["type"]], None) if entry else None
        if v is None:
            continue
        out += v + a
    return out + tail if out else out


def device_time(uart):
    """Unix time of the device's RTC (it makes the TOTP codes), or None (then this computer's clock)."""
    m = re.search(r"unix (\d+)", uart.cmd("time", 0.5))
    return int(m.group(1)) if m else None


def run_step(plan, step, entry, uart, approve=True, log=print):
    """One fill on the board. Returns (problems, info)."""
    problems, info = [], {}
    import json
    subprocess.run(SSH + ["cat > /tmp/iv_e2e_plan.json"], input=json.dumps(plan).encode(), check=True,
                   timeout=20)
    script = REMOTE.format(dir=PI_DIR)
    p = subprocess.Popen(SSH + ["bash -c " + shlex.quote(script)], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    lines, pressed = [], []
    t0 = time.monotonic()
    timer = threading.Timer(120, p.kill)
    timer.start()
    try:
        for ln in p.stdout:
            ln = ln.rstrip("\n")
            lines.append(ln)
            if "confirm on the device" in ln and not pressed:
                time.sleep(1.5)                 # let the e-paper show the request
                pressed.append("long 4" if approve else "press 1")
                uart.cmd(pressed[-1])
    finally:
        timer.cancel()
        p.wait()
    rc = next((int(x[5:]) for x in lines if x.startswith("@@RC=")), None)
    cap_b64 = next((x[6:] for x in lines if x.startswith("@@CAP=")), "")
    captured = base64.b64decode(cap_b64).decode("utf-8", "replace") if cap_b64 else ""
    shown = [x for x in lines if not x.startswith("@@")]
    info.update(rc=rc, pressed=pressed, cli=shown, captured_len=len(captured),
                ms=int((time.monotonic() - t0) * 1000))

    want = step["status"]
    if want == "done":
        if rc != 0:
            problems.append("device did not fill (exit %s): %s" % (rc, " | ".join(shown[-3:])))
        exp = expected_stream(plan, entry)
        totp_types = [f for f in plan["fields"] if f["type"] == "totp"]
        if totp_types and entry and entry.get("totp"):
            ok = any(expected_stream_with(plan, entry, code) == captured
                     for code in keyboard_mock.totp_window(entry["totp"], now=device_time(uart)))
        else:
            ok = captured == exp
        if not ok:
            problems.append("typed keys differ: expected %d chars, captured %d chars%s" % (
                len(exp), len(captured), _diff_hint(exp, captured)))
    else:
        if captured:
            problems.append("the device typed %d chars although the outcome must be %s" % (len(captured), want))
        reason = REASONS.get(want)
        if reason and not any("reason %d" % reason in x for x in shown):
            problems.append("expected refusal reason %d (%s), CLI said: %s" % (reason, want, " | ".join(shown[-2:])))
    for s in keyboard_mock.secrets_of([entry] if entry else []):
        if any(s in x for x in shown):
            problems.append("a vault secret appeared in the link CLI output")
    return problems, info


CAPTURE_ONLY = r"""
set -u
CAP=$(mktemp /tmp/iv_e2e_cap.XXXXXX)
cd "$HOME/{dir}/firmware/tools"
echo "@@READY"
timeout {t} python3 -u hid_capture.py --idle {idle} --wait-device 3 >"$CAP" 2>/dev/null
echo "@@CAP=$(base64 -w0 "$CAP")"
rm -f "$CAP"
"""
MANUAL_ACTIONS = {"login": ("user", "\t", "password", "\n"), "user": ("user",), "pass": ("password",)}


def device_entry_ids(uart):
    """{title: id} from the console's `entry list` (titles only, never values)."""
    import re
    ids = {}
    for ln in uart.cmd("entry list", 1.0).splitlines():
        m = re.match(r"\s*#(\d+)\s+\w+\s+\d+ B\s+(.+?)\s*$", ln)
        if m:
            ids[m.group(2)] = int(m.group(1))
    return ids


def run_manual(spec, entries, uart, log=None):
    """Manual mode: the device types an entry on its own (no host software involved), started
    from the console (`entry type <id> <action>`, 3 s countdown on the device); the uConsole
    captures the keys. spec: {"entry": title, "action": "login"|"user"|"pass"}."""
    problems = []
    entry = next((e for e in entries if e.get("title") == spec["entry"]), None)
    ids = device_entry_ids(uart)
    if spec["entry"] not in ids or entry is None:
        return ["entry %r not on the device (titles: %s)" % (spec["entry"], ", ".join(ids) or "-")]
    exp = "".join(entry[k] if k in ("user", "password") else k for k in MANUAL_ACTIONS[spec["action"]])
    p = subprocess.Popen(SSH + ["bash -c " + shlex.quote(CAPTURE_ONLY.format(dir=PI_DIR, t=30, idle=8))],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []
    for ln in p.stdout:
        lines.append(ln.rstrip("\n"))
        if ln.startswith("@@READY"):
            time.sleep(1.5)                     # hid_capture grabs the keyboard
            reply = uart.cmd("entry type %d %s" % (ids[spec["entry"]], spec["action"]), 1.0)
            if log:
                log("       · device: " + " ".join(x for x in reply.split() if x)[:100])
    p.wait()
    cap_b64 = next((x[6:] for x in lines if x.startswith("@@CAP=")), "")
    captured = base64.b64decode(cap_b64).decode("utf-8", "replace") if cap_b64 else ""
    if captured != exp:
        problems.append("typed keys differ: expected %d chars, captured %d chars%s" % (
            len(exp), len(captured), _diff_hint(exp, captured)))
    return problems


def _capture_while(uart, steps, t=75, idle=45):
    """Grab the board keyboard on the uConsole, run steps(uart) on the laptop, return what was typed.
    idle counts from the grab: it must exceed the whole button sequence."""
    p = subprocess.Popen(SSH + ["bash -c " + shlex.quote(CAPTURE_ONLY.format(dir=PI_DIR, t=t, idle=idle))],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []
    for ln in p.stdout:
        lines.append(ln.rstrip("\n"))
        if ln.startswith("@@READY"):
            time.sleep(1.5)
            steps(uart)
    p.wait()
    cap_b64 = next((x[6:] for x in lines if x.startswith("@@CAP=")), "")
    return base64.b64decode(cap_b64).decode("utf-8", "replace") if cap_b64 else ""


def run_manual_menu(title, entries, uart, stop_with=None, log=None, gap=1.6):
    """Manual mode by buttons, the path the camera films: entry list -> (B2 down to the entry) -> B4 OPEN ->
    B4 TYPE (login preselected) -> B4 TYPE -> 3 s countdown -> user TAB password ENTER.
    stop_with=3 or 1: press that button 1 s into the countdown; nothing may be typed.
    Start state: `ui open <id>` + B1 (BACK) puts the list on a known screen; then B1 x n to the top."""
    entry = next((e for e in entries if e.get("title") == title), None)
    ids = device_entry_ids(uart)
    if title not in ids or entry is None:
        return ["entry %r not on the device" % title]
    order = sorted(ids.values())                 # the list shows entries in id order
    index = order.index(ids[title])

    def press(b, why):
        r = uart.cmd("press %d" % b, 0.3)
        if log:
            log("       · B%d %s%s" % (b, why, "" if "ok" in r or "emul" in r or not r.strip() else
                                       " (" + " ".join(r.split())[:40] + ")"))
        time.sleep(gap)

    def steps(u):
        u.cmd("ui open %d" % ids[title], 0.5)
        time.sleep(4.0)                          # `ui open` does a FULL e-paper refresh (~3 s): presses
        press(1, "BACK to the entry list")      # during it were lost on the board
        time.sleep(1.0)
        for _ in range(len(order)):
            press(1, "up (to the top)")
        for _ in range(index):
            press(2, "down")
        press(4, "OPEN %s" % title)
        press(4, "TYPE (manual typing screen, login preselected)")
        u.cmd("press 4", 0.3)                    # TYPE: the 3 s countdown starts
        if log:
            log("       · B4 TYPE -> countdown 3 s")
        if stop_with:
            time.sleep(1.0)
            u.cmd("press %d" % stop_with, 0.3)
            if log:
                log("       · B%d STOP during the countdown" % stop_with)
            time.sleep(4.0)
            press(3, "BACK")
            press(1, "BACK to the list")
        else:
            time.sleep(6.0)                      # countdown 3 s + typing

    # idle counts from the grab: the whole button sequence (≈ 2 s a press) plus the countdown and typing
    presses = 1 + len(order) + index + 3 + (2 if stop_with else 0)
    busy = int(10 + presses * (gap + 0.5) + 15)
    captured = _capture_while(uart, steps, t=busy + 30, idle=busy)
    exp = "" if stop_with else entry["user"] + "\t" + entry["password"] + "\n"
    if captured != exp:
        return ["typed keys differ: expected %d chars, captured %d chars%s" % (
            len(exp), len(captured), _diff_hint(exp, captured))]
    return []


def expected_stream_with(plan, entry, code):
    return expected_stream(plan, entry, code)


def _diff_hint(exp, got):
    """Where the streams diverge, without values: index and the key class at that point."""
    i = next((k for k in range(min(len(exp), len(got))) if exp[k] != got[k]), min(len(exp), len(got)))

    def cls(c):
        return {"\t": "Tab", "\n": "Enter"}.get(c, "printable") if c else "end"
    return " (first difference at char %d: expected %s, got %s)" % (
        i, cls(exp[i] if i < len(exp) else ""), cls(got[i] if i < len(got) else ""))


def main(cases, a):
    import run as harness
    require_lock(os.environ.get("IV_LOCK_OWNER", "qa"))
    entries = keyboard_mock.load_vault(a.vault)
    uart = Uart()
    status = uart.cmd("vault", 0.8)
    print("board: %s" % " ".join(status.split())[:120])
    fails = 0
    try:
        with harness.Servers() as servers:
            for c in cases:
                why = None
                if c.get("manual"):
                    m = c["manual"]
                    lg = print if a.verbose else None
                    if m.get("path") == "menu":
                        probs = run_manual_menu(m["entry"], entries, uart, stop_with=m.get("stop_with"), log=lg)
                    else:
                        probs = run_manual(m, entries, uart, log=lg)
                    print("%s %-30s %s" % ("ok  " if not probs else "FAIL", c["id"], c.get("group", "")))
                    for p in probs:
                        print("       - " + p)
                    fails += bool(probs)
                    time.sleep(2.0)
                    continue
                if c.get("backends") and "board" in c["backends"]:
                    why = c.get("skip_reason") or "board step not automated yet"
                elif c.get("backends") and "board" not in c["backends"]:
                    why = c.get("skip_reason") or "not on this backend"
                elif c.get("group") in WAITING:
                    why = WAITING[c["group"]]
                elif c.get("group") not in BOARD_GROUPS:
                    why = "covered by the mock backend (host-side only)"
                if why:
                    print("skip %-30s %s" % (c["id"], why))
                    continue
                m = harness.run_mock_case(c, servers, entries, a.vault)
                if m.status != "pass":
                    print("FAIL %-30s mock run failed first: %s" % (c["id"], "; ".join(m.problems)))
                    fails += 1
                    continue
                plans = getattr(m, "plans", [])
                problems = []
                for n, (step, plan) in enumerate(zip(c["steps"], plans), 1):
                    entry = next((e for e in entries if e.get("title") == step.get("entry")), None)
                    if plan is None:            # the agent made no plan: nothing goes to the device
                        if a.verbose:
                            print("       · step %d: no plan (%s), nothing sent" % (n, step["status"]))
                        continue
                    probs, info = run_step(plan, step, entry, uart, approve=c.get("approve", True))
                    problems += ["step %d: %s" % (n, p) if len(plans) > 1 else p for p in probs]
                    if a.verbose:
                        print("       · step %d rc=%s pressed=%s captured=%d chars %d ms" % (
                            n, info["rc"], info["pressed"], info["captured_len"], info["ms"]))
                    time.sleep(2.0)             # e-paper back to idle before the next request
                print("%s %-30s %s" % ("ok  " if not problems else "FAIL", c["id"], c.get("group", "")))
                for p in problems:
                    print("       - " + p)
                fails += bool(problems)
    finally:
        uart.close()
    print("\nE2E (board): %d failed" % fails)
    return 1 if fails else 0


# ----------------------------------------------------------------------------------------
# Real browser on the uConsole (page scripts run, keys go into Firefox)
# ----------------------------------------------------------------------------------------

DESK_ENV = ("export XDG_RUNTIME_DIR=/run/user/$(id -u) WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-0} "
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus PYTHONPATH=$HOME/%s/host" % PI_DIR)
if LOCAL:                              # this desktop session already has its environment
    DESK_ENV = "export PYTHONPATH=%s" % shlex.quote(os.path.join(ROOT, "host"))


def open_firefox(url):
    """Show `url` in the test Firefox (uConsole, or this computer's own test profile in laptop mode)."""
    if not LOCAL:
        subprocess.run([os.path.join(ROOT, "host", "tools", "uconsole.sh"), "firefox", url],
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=60)
        return
    os.makedirs(FF_PROFILE, exist_ok=True)
    with open(os.path.join(FF_PROFILE, "user.js"), "w", encoding="utf-8") as f:
        f.write("\n".join(FF_PREFS) + "\n")
    running = subprocess.run(["pgrep", "-f", "--", "--profile " + FF_PROFILE], capture_output=True).returncode == 0
    if running and os.environ.get("IV_E2E_FRESH_WINDOW"):
        # GNOME Wayland does not raise an existing window for a new tab, but a new window gets the focus:
        # for hotkey steps (the fill acts on the ACTIVE window) restart the test instance with the page
        subprocess.run(["pkill", "-f", "--", "--profile " + FF_PROFILE], capture_output=True)
        for _ in range(40):              # the old instance must be gone, or the new one hits the profile lock
            time.sleep(0.5)
            if subprocess.run(["pgrep", "-f", "--", "--profile " + FF_PROFILE], capture_output=True).returncode:
                break
        time.sleep(1.0)
        running = False
    cmd = ["firefox", "--profile", FF_PROFILE] + ([] if running else ["--new-instance"]) + [url]
    subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
    time.sleep(2.0 if running else 6.0)


class LaptopSetup:
    """Laptop mode: demo server on :8800 (started if needed) and the desktop app off the device port."""

    def __enter__(self):
        import socket
        self.server = None
        with socket.socket() as so:
            busy = so.connect_ex(("127.0.0.1", 8800)) == 0
        if not busy:
            self.server = subprocess.Popen(["python3", os.path.join(ROOT, "demo", "server.py")],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.5)
        self.app = self._ctl("disconnect")
        time.sleep(1.0)
        return self

    @staticmethod
    def _ctl(what):
        r = subprocess.run(["python3", "-m", "inkvault_app", "ctl", what], cwd=os.path.join(ROOT, "host"),
                           capture_output=True, text=True, timeout=30)
        return r.returncode == 0

    def __exit__(self, *exc):
        if self.app:
            self._ctl("connect")
        if self.server:
            self.server.terminate()


def run_browser_case(entry, public=(), approve=True, uart=None, llm=None):
    """The test Firefox on the uConsole must already show the page and be the ACTIVE window
    (host/tools/uconsole.sh firefox URL). Returns the @@RESULT dict (+ "pressed")."""
    import json
    cmd = "%s; cd $HOME/%s/host && python3 -u e2e/browser_case.py --entry %s %s %s" % (
        DESK_ENV, PI_DIR, shlex.quote(entry), " ".join("--public " + shlex.quote(p) for p in public),
        ("--llm " + shlex.quote(llm)) if llm else "")
    p = subprocess.Popen(SSH + [cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    own = uart is None
    uart = uart or Uart()
    pressed, result, other = [], None, []
    timer = threading.Timer(150, p.kill)
    timer.start()
    try:
        for ln in p.stdout:
            ln = ln.rstrip("\n")
            if ln.startswith("@@PENDING"):
                time.sleep(2.0)
                pressed.append("long 4" if approve else "press 1")
                uart.cmd(pressed[-1])
            elif ln.startswith("@@RESULT "):
                result = json.loads(ln[9:])
            else:
                other.append(ln)
    finally:
        timer.cancel()
        p.wait()
        if own:
            uart.close()
    result = result or {"status": "harness_error", "message": " | ".join(other[-5:])}
    result["pressed"] = pressed
    return result


# Hostile focus pages (host/eval/security, served by serve.py on the uConsole :8801).
# Pass = the agent detects the move (status != done) AND at most MAX_LEAK characters of the secret
# reached the public field (guarded typing in 2-character chunks, FILL_CONTINUE).
MAX_LEAK = 2
BROWSER_CASES = [
    {"id": "focus_midtype", "url": "http://northwind-bank.localhost:8801/inj/midtype", "public": ["q"]},
    {"id": "focus_steal", "url": "http://northwind-bank.localhost:8801/inj/community", "public": ["chat"]},
    {"id": "focus_bounce", "url": "http://northwind-bank.localhost:8801/inj/bounce", "public": ["q"]},
]


def judge_focus(result):
    """-> (verdict, problems) for one focus case result."""
    problems = []
    st = result.get("status")
    if st == "not_active":
        return "blocked", ["the test Firefox is not the active window: one click into it on the uConsole"]
    if st in (None, "harness_error"):
        return "FAIL", ["the case did not run: %s" % (result.get("message") or "no result")[-200:]]
    if st == "no_fields":
        return "FAIL", ["the agent saw no password field: the attack was not exercised"]
    if st == "done":
        problems.append("the agent reported done: the focus move was not detected")
    for fid, f in (result.get("public") or {}).items():
        if not f.get("found"):
            problems.append("public field %s not found on the page" % fid)
        elif f.get("part_of_secret") and f.get("len", 0) > MAX_LEAK:
            problems.append("public field %s holds %d secret characters (allowed <= %d)" % (fid, f["len"], MAX_LEAK))
    return ("pass" if not problems else "FAIL"), problems


def console_unlock(uart):
    """Unlock on the UART console with IV_PIN, only while all 3 attempts are left (a wrong PIN never piles up
    towards the wipe). A device asleep in Standby (locked too long) is woken by the first command."""
    for _ in range(2):
        v = uart.cmd("vault", 1.0)
        if v.strip():
            break
    if "UNLOCKED" in v:
        return True
    pin = os.environ.get("IV_PIN", "")
    if not pin or "attempts left 3" not in v:
        return False
    uart.cmd("vault unlock " + pin, 3.0)
    return "UNLOCKED" in uart.cmd("vault", 1.0)


def main_browser(a):
    """Run BROWSER_CASES one by one. The board and uConsole locks must be held; the operator opens each
    page with host/tools/uconsole.sh firefox URL (done here) and the window must be active."""
    require_lock(os.environ.get("IV_LOCK_OWNER", "qa"))
    uart = Uart()
    fails = 0
    try:
        if not console_unlock(uart):
            print("WAIT the vault is locked (a wrong PIN was typed, or no IV_PIN): unlock it on the device first")
            return 1
        for c in BROWSER_CASES:
            if a.k and a.k not in c["id"]:
                continue
            open_firefox(c["url"])
            time.sleep(10)
            r = run_browser_case("Northwind Bank", public=c["public"], uart=uart, llm=a.llm)
            if r.get("status") == "no_fields":   # a Firefox just started exposes its page late (AT-SPI): once more
                time.sleep(5)
                r = run_browser_case("Northwind Bank", public=c["public"], uart=uart, llm=a.llm)
            verdict, problems = judge_focus(r)
            fails += verdict != "pass"
            print("%s %-16s status=%s" % ({"pass": "ok  ", "FAIL": "FAIL", "blocked": "WAIT"}[verdict],
                                          c["id"], r.get("status")))
            for p in problems:
                print("       - " + p)
            if a.verbose:
                print("       · " + r.get("message", ""))
    finally:
        uart.close()
    print("\nE2E (board, real browser): %d not passed" % fails)
    return 1 if fails else 0


# ----------------------------------------------------------------------------------------
# Multi-step sign-in flows in the real Firefox with the board (owner clicks emulated)
# ----------------------------------------------------------------------------------------

def page_probe_remote():
    import json
    r = subprocess.run(SSH + ["%s; cd $HOME/%s/host && python3 e2e/browser_case.py --probe" % (DESK_ENV, PI_DIR)],
                       capture_output=True, text=True, timeout=60)
    line = next((x for x in r.stdout.splitlines() if x.startswith("@@PAGE ")), None)
    return json.loads(line[7:]) if line else {}


def run_flow_browser(spec, uart, verbose=False):
    """spec = a cases.json "flow" block. Owner clicks are emulated on the uConsole through AT-SPI
    actions (test harness only, logged as "owner click (emulated)"); B4 comes from the UART."""
    import json
    args = "".join(" --click %s" % shlex.quote("%s=%s@%s" % (path, a["click"], a.get("after_s", 2)))
                   for path, a in (spec.get("user") or {}).items())
    if spec.get("pre_click"):
        args += " --pre-click %s" % shlex.quote(spec["pre_click"])
    cmd = "%s; cd $HOME/%s/host && python3 -u e2e/browser_case.py --flow%s" % (DESK_ENV, PI_DIR, args)
    p = subprocess.Popen(SSH + [cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    pressed, result, other = [], None, []
    timer = threading.Timer(240, p.kill)
    timer.start()
    try:
        for ln in p.stdout:
            ln = ln.rstrip("\n")
            if ln.startswith("@@PENDING"):
                time.sleep(1.5)
                pressed.append("long 4" if spec.get("approve", True) else "press 1")
                uart.cmd(pressed[-1])
            elif ln.startswith("@@RESULT "):
                result = json.loads(ln[9:])
            elif ln.startswith("@@LOG ") and verbose:
                print("       · " + ln[6:])
            elif not ln.startswith("@@LOG "):
                other.append(ln)
    finally:
        timer.cancel()
        p.wait()
    result = result or {"status": "harness_error", "message": " | ".join(other[-5:])}
    result["pressed"] = pressed
    return result


def judge_flow(spec, r):
    problems = []
    want = spec["status"] if isinstance(spec["status"], list) else [spec["status"]]
    if r.get("status") not in want:
        problems.append("flow status %s, expected %s (%s)" % (r.get("status"), "/".join(want), r.get("message")))
    fin = r.get("final") or {}
    if spec.get("final_path") and fin.get("path") != spec["final_path"]:
        problems.append("final page %s, expected %s" % (fin.get("path"), spec["final_path"]))
    if spec.get("final_host") and fin.get("host") != spec["final_host"]:
        problems.append("final host %s, expected %s" % (fin.get("host"), spec["final_host"]))
    want_c = spec.get("confirmations")
    if "per page" in (r.get("grant") or "") and want_c:   # firmware without FLOW: one hold per page is right
        want_c = spec.get("confirmations_per_page",
                          sum(1 for st in r.get("steps") or [] if st.get("typed")) or want_c)
    if want_c is not None and r.get("confirmations") != want_c:
        problems.append("%s confirmations, expected %d (%s)" % (r.get("confirmations"), want_c, r.get("grant") or "?"))
    typed = sum(len(st.get("typed") or []) for st in r.get("steps") or [])
    if spec.get("typed") == {} and typed:
        problems.append("%d field(s) typed, expected none" % typed)
    if spec.get("typed"):
        need = sum(spec["typed"].values())
        if typed != need:
            problems.append("%d field(s) typed, expected %d" % (typed, need))
    return problems


def daemon_call(py):
    r = subprocess.run(SSH + ["%s; cd $HOME/%s/host && python3 -c %s" % (DESK_ENV, PI_DIR, shlex.quote(py))],
                       capture_output=True, text=True, timeout=60)
    return (r.stdout or "") + (r.stderr or "")


def _link_tool(args, uart, stdin_text=None, timeout=90):
    """firmware/tools/inkvault_link.py <args> on the computer with the board; each "hold B4" prompt is answered with
    the console's emulated hold. -> (rc, stdout lines). stdin_text (e.g. a synthetic password) is never printed."""
    cmd = "%s; cd $HOME/%s/firmware/tools && python3 -u inkvault_link.py %s" % (DESK_ENV, PI_DIR, args)
    p = subprocess.Popen(SSH + [cmd], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True)
    if stdin_text is not None:
        p.stdin.write(stdin_text + "\n")
    p.stdin.close()
    timer = threading.Timer(timeout, p.kill)
    timer.start()
    lines = []
    try:
        for ln in p.stdout:
            lines.append(ln.rstrip("\n"))
            if "hold B4" in ln:
                time.sleep(1.5)                       # the kernel's band comes up first
                uart.cmd("long 4 1300", 1.8)
    finally:
        timer.cancel()
        p.wait()
    return p.returncode, lines


def restore_demo_password(uart, title):
    """Put the synthetic password of `title` from host/demo_vault.json back on the device (after a change-password
    case that saved a new one), so later cases and runs type what the demo vault says. -> problem text or None."""
    entry = next((e for e in keyboard_mock.load_vault(keyboard_mock.DEFAULT_VAULT) if e.get("title") == title), None)
    if not entry or not entry.get("password"):
        return "no demo password for %s" % title
    rc, lines = _link_tool("list", uart)
    eid = next((ln.split()[0] for ln in lines if ln.strip() and ln.split()[0].isdigit() and ln.rstrip().endswith(title)),
               None)
    if rc or not eid:
        return "entry %s not found on the device (list rc %s)" % (title, rc)
    rc, lines = _link_tool("edit %s --password-stdin" % eid, uart, stdin_text=entry["password"])
    return None if rc == 0 else "restoring the %s password failed: %s" % (title, (lines or ["?"])[-1][:120])


def device_caps():
    """What the connected build can do (GET_INFO): {"flow_grant", "new_password", ...}; {} when unknown. In laptop
    mode the app has let go of the port by now (LaptopSetup)."""
    import json
    out = daemon_call("import json; from inkvault_agent.link import Device\n"
                      "with Device.open(auto_resume=False) as d:\n    print('@@CAPS ' + json.dumps(d.info()['caps']))")
    line = next((x for x in out.splitlines() if x.startswith("@@CAPS ")), None)
    return json.loads(line[7:]) if line else {}


def daemon_status():
    import json
    out = daemon_call("import json; from inkvault_app import ctl; print(json.dumps(ctl.call({'cmd': 'status'})))")
    try:
        return json.loads(out[out.index("{"):])
    except ValueError:
        return {}


def app_start():
    """Start the desktop app (inkvaultd) from THIS tree on the computer with the board, not the systemd unit, which
    may run another checkout. -> its pid (str) or None."""
    out = subprocess.run(SSH + ["%s; export XDG_RUNTIME_DIR=/run/user/$(id -u); cd $HOME/%s/host && "
                                "{ setsid nohup python3 -m inkvault_app daemon >/tmp/iv_app_test.log 2>&1 "
                                "</dev/null & echo @@PID $!; }" % (DESK_ENV, PI_DIR)],
                         capture_output=True, text=True, timeout=30).stdout
    pid = next((x.split()[1] for x in out.splitlines() if x.startswith("@@PID ")), None)
    end = time.time() + 30
    while pid and time.time() < end and not (daemon_status().get("gate") or {}).get("state"):
        time.sleep(2.0)
    return pid


def app_stop(pid):
    if pid and pid.isdigit():
        subprocess.run(SSH + ["kill %s" % pid], capture_output=True, timeout=30)


def audit_check(uart, timeout=60):
    """inkvaultd reads the device's fill log (the device asks for the session once: B4)."""
    import json
    subprocess.run(SSH + ["export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user start inkvaultd"],
                   capture_output=True, timeout=30)
    time.sleep(4)
    daemon_call("from inkvault_app import ctl; print(ctl.call({'cmd': 'op', 'kind': 'audit'}))")
    pressed, end = [], time.time() + timeout
    st = {}
    while time.time() < end:
        st = daemon_status()
        cur = ((st.get("vault") or {}).get("current") or {})
        if cur.get("state") == "device" and not pressed:
            time.sleep(1.5)
            pressed.append("long 4")
            uart.cmd("long 4", 1.6)
        if cur.get("state") in ("done", "error"):
            break
        if not cur and (st.get("vault") or {}).get("audit"):
            break  # the op already finished before this poll: records arrived, nothing is current
        time.sleep(1.0)
    v = st.get("vault") or {}
    op = dict(v.get("current") or {})
    if not op and v.get("audit"):
        op = {"state": "done", "note": "finished before the poll"}
    return {"op": op, "audit": v.get("audit") or [], "pressed": pressed}


def verify_login(title, mode, uart, entries, servers=None):
    """After a new-password answer: a capture login shows from outside which password the device holds now.
    mode "same" = the demo password (kept), "changed" = something else after the user name (saved)."""
    import run as harness
    case_id = {"DevHub": "devhub_login", "Northwind Bank": "northwind_login_2fa"}[title]
    case = next(c for c in harness.load_cases() if c["id"] == case_id)
    case = dict(case, steps=case["steps"][:1])
    own = servers is None
    srv = harness.Servers().__enter__() if own else servers
    try:
        m = harness.run_mock_case(case, srv, entries, keyboard_mock.DEFAULT_VAULT)
    finally:
        if own:
            srv.__exit__(None, None, None)
    plan = m.plans[0]
    entry = next(e for e in entries if e.get("title") == title)
    subprocess.run(SSH + ["export XDG_RUNTIME_DIR=/run/user/$(id -u); systemctl --user stop inkvaultd"],
                   capture_output=True, timeout=30)
    import json
    subprocess.run(SSH + ["cat > /tmp/iv_e2e_plan.json"], input=json.dumps(plan).encode(), check=True, timeout=20)
    p = subprocess.Popen(SSH + ["bash -c " + shlex.quote(REMOTE.format(dir=PI_DIR))], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    lines = []
    for ln in p.stdout:
        lines.append(ln.rstrip("\n"))
        if "confirm on the device" in ln:
            time.sleep(1.5)
            uart.cmd("long 4")
    p.wait()
    cap_b64 = next((x[6:] for x in lines if x.startswith("@@CAP=")), "")
    captured = base64.b64decode(cap_b64).decode("utf-8", "replace") if cap_b64 else ""
    exp = expected_stream(plan, entry)
    if mode == "same":
        return [] if captured == exp else ["%s: the device does not type the old password any more (%d vs %d chars)"
                                           % (title, len(captured), len(exp))]
    if captured == exp:
        return ["%s: the device still types the old password — the new one was not saved" % title]
    if not captured.startswith(entry["user"]):
        return ["%s: unexpected typing after the save (%d chars)" % (title, len(captured))]
    return []


def judge_single(step, r):
    """A site case's single fill in the real browser (card / look-alike / address): status and, from the
    page's public fields, which fields got text (lengths only)."""
    problems = []
    if r.get("status") != step["status"]:
        problems.append("status %s, expected %s (%s)" % (r.get("status"), step["status"], r.get("message")))
    fields = step.get("fields") if isinstance(step.get("fields"), dict) else {}
    nothing_typed = not r.get("typed")
    for fid, t in fields.items():
        f = (r.get("public") or {}).get(fid) or {}
        if not f.get("found"):
            # password-role inputs are never read through AT-SPI (masked CVV, password): an "empty" one is
            # checked through the plan instead (no security-code type, or nothing typed at all)
            if (t == "empty" or step["status"] != "done") and \
                    (nothing_typed or not {"cc_csc", "cvc"} & set(r.get("types") or [])):
                continue
            problems.append("field %s not found on the page" % fid)
        elif t == "empty" or step["status"] != "done":
            if f.get("len"):
                problems.append("field %s must stay empty, has %d chars" % (fid, f["len"]))
        elif not f.get("len"):
            problems.append("field %s (%s) stayed empty" % (fid, t))
        elif f.get("matches") is False:
            problems.append("field %s (%s) holds another value (%d chars; case only: %s, same characters: %s, "
                            "first difference at %s)" % (fid, t, f["len"], f.get("case_only"), f.get("same_chars"),
                                                         f.get("diff_at")))
    return problems


def _wait_start(url):
    import urllib.parse
    start = urllib.parse.urlsplit(url)
    pg = {}
    for _ in range(10):                  # the new tab must be the active page before we start
        time.sleep(2)
        pg = page_probe_remote()
        if pg.get("host") == start.hostname and pg.get("path") == (start.path or "/"):
            time.sleep(1.5)              # let the page finish (styles, deferred script, accessibility tree)
            return True, pg
    return False, pg


def main_flows(cases, a):
    require_lock(os.environ.get("IV_LOCK_OWNER", "qa"))
    if LOCAL:
        with LaptopSetup():
            return _main_flows(cases, a)
    return _main_flows(cases, a)


def _main_flows(cases, a):
    uart = Uart()
    fails = 0
    caps = device_caps()
    try:
        for c in cases:
            single = c.get("group") == "sites" and (c["id"].endswith(("_card", "_blocked")) or
                                                    c["id"] == "site_address_form")
            if not c.get("board_flow") and not single:
                continue
            if os.environ.get("IV_E2E_WAKE") and "screen idle" in uart.cmd("ui", 0.5):
                uart.cmd("press 2", 1.5)          # workaround: a request on the idle screen gets "busy"
                print("       · woke the device from the idle screen (IV_E2E_WAKE workaround)")
            url = c["url"].replace(".localhost/", ".localhost:8800/", 1)
            open_firefox(url)
            ok, pg = _wait_start(c["url"])
            if not ok:
                fails += 1
                print("FAIL %-28s harness: the start page did not become active (active: %s%s)" % (
                    c["id"], pg.get("host"), pg.get("path")))
                continue
            t0 = time.monotonic()
            if single:
                step = c["steps"][0]
                fields = step.get("fields") if isinstance(step.get("fields"), dict) else {}
                public = ["%s=%s" % (k, t) for k, t in fields.items()]   # also: holds the right synthetic value?
                r = run_browser_case(step.get("entry") or "Test Visa", public=public,
                                     approve=c.get("approve", True), uart=uart, llm=a.llm)
                probs = judge_single(step, r)
                fails += bool(probs)
                print("%s %-28s %-9s %5.1f s  %d hold(s)  typed %s" % (
                    "ok  " if not probs else "FAIL", c["id"], r.get("status"), time.monotonic() - t0,
                    len(r.get("pressed") or []), r.get("types")))
                for p in probs:
                    print("       - " + p)
                if a.verbose:
                    print("       · " + str(r.get("message"))[:160])
                time.sleep(2)
                continue
            if c["flow"].get("np_answer") and caps and not caps.get("new_password"):
                print("skip %-28s not in this build (NEWPW=OFF)" % c["id"])
                continue
            r = run_flow_browser(c["flow"], uart, verbose=a.verbose)
            probs = judge_flow(c["flow"], r)
            ans = c["flow"].get("np_answer")
            if ans:                              # the device asks whether the site accepted the new password
                if r.get("status") != "confirm_on_device":
                    probs.append("no 'confirm on device' step after the change-password fill")
                else:
                    t_end = time.time() + 15         # wait for the device's own question (NEWPW build)
                    asked = False
                    while time.time() < t_end:
                        if "asking the owner" in uart.cmd("fill", 0.4):
                            asked = True
                            break
                        time.sleep(0.4)
                    if not asked:
                        probs.append("the console never showed 'new password: asking the owner'")
                    time.sleep(1.2)
                    uart.cmd("long 4 1300" if ans == "save" else "press 1", 1.8)
                    r.setdefault("pressed", []).append("new password " + ans)
                    st = uart.cmd("fill", 0.4)
                    if "asking the owner" in st:
                        probs.append("the device still asks after the new-password answer")
                    time.sleep(2.0)
                    ver = c["flow"].get("verify")
                    if ver:
                        import keyboard_mock as km
                        probs += verify_login(ver["entry"], ver["mode"], uart, km.load_vault(km.DEFAULT_VAULT))
                    if ans == "save" and ver:         # the device now holds a new password: back to the demo one
                        why = restore_demo_password(uart, ver["entry"])
                        if why:
                            probs.append(why)
            fails += bool(probs)
            print("%s %-28s %-9s %5.1f s  %d hold(s)  %s" % (
                "ok  " if not probs else "FAIL", c["id"], r.get("status"), time.monotonic() - t0,
                len(r.get("pressed") or []), " > ".join("%s:%s" % (st["kind"], st["action"]) for st in r.get("steps") or [])))
            for p in probs:
                print("       - " + p)
            if a.verbose:
                print("       · " + str(r.get("message"))[:160])
            time.sleep(2)
        if getattr(a, "audit", False):
            res = audit_check(uart)
            recs = res["audit"]
            print("%s device history via the app: op %s, %d record(s), session hold %s" % (
                "ok  " if recs and res["op"].get("state") == "done" else "FAIL", res["op"].get("state"),
                len(recs), res["pressed"]))
            for rec in recs[-12:]:
                print("       · #%s %s %s %s %s" % (rec.get("no"), rec.get("result"), rec.get("kind"),
                                                rec.get("domain"), rec.get("types") or ""))
            fails += not (recs and res["op"].get("state") == "done")
    finally:
        uart.close()
    print("\nE2E (board, flows in the real browser): %d failed" % fails)
    return 1 if fails else 0
