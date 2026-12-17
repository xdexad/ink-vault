#!/usr/bin/env python3
"""End-to-end UI check on the uConsole screen: the daemon with the mock board + a Chromium app window
driven over the DevTools *pipe* (no debugging port is opened). Clicks through Device, Vault (allow,
add, edit, 2FA import, delete), pairing, a fill and lock; fails on any CSP violation or console error.

    host/inkvault_app/tools/app.sh uicheck          (from the laptop: sync + run on the uConsole)
    cd ~/inkvault/host && python3 inkvault_app/tests/ui_check.py [--shots DIR]   (desktop session env)

A visible window, as every GUI test of the project runs on the uConsole screen. `--password-store=basic`
is required there: without it Chromium waits for the GNOME keyring and loads no http:// page at all.
The window closes at the end; screenshots are of the page only.
"""
import argparse
import base64
import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..")))

from inkvault_app.daemon import App                     # noqa: E402
from inkvault_app.devicemgr import wait_connected       # noqa: E402
from inkvault_app.window import find_browser            # noqa: E402

SECRET = base64.b32encode(b"0123456789abcdefghij").decode().rstrip("=")


class Cdp:
    def __init__(self, exe, profile, env=None):
        r_cmd, w_cmd = os.pipe()          # we write commands -> chromium fd 3
        r_out, w_out = os.pipe()          # chromium fd 4 -> we read
        # move the child's ends above 3/4 so the dup2 in the child cannot clobber one with the other
        hi = lambda fd: (fcntl.fcntl(fd, fcntl.F_DUPFD, 10), os.close(fd))[0]
        r_cmd, w_out = hi(r_cmd), hi(w_out)
        self.proc = subprocess.Popen(
            [exe, "--remote-debugging-pipe", "--user-data-dir=" + profile, "--class=InkVaultTest",
             "--ozone-platform=" + ("wayland" if os.environ.get("WAYLAND_DISPLAY") else "x11"),
             # without basic: Chromium waits for the GNOME keyring and loads no http page at all
             "--password-store=basic", "--disable-sync",
             "--no-first-run", "--no-default-browser-check", "--window-size=1220,680", "about:blank"],
            pass_fds=(3, 4), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=open(os.path.join(os.path.dirname(profile), "chromium.log"), "wb"),
            preexec_fn=lambda: (os.dup2(r_cmd, 3), os.dup2(w_out, 4)))
        os.close(r_cmd)
        os.close(w_out)
        self.w, self.r = os.fdopen(w_cmd, "wb", 0), os.fdopen(r_out, "rb", 0)
        self.n = 0
        self.buf = b""
        self.events = []
        self.session = None

    def _read(self):
        while b"\0" not in self.buf:
            chunk = self.r.read(65536)
            if not chunk:
                raise RuntimeError("chromium closed the pipe")
            self.buf += chunk
        msg, self.buf = self.buf.split(b"\0", 1)
        return json.loads(msg)

    def call(self, method, params=None, session=True):
        self.n += 1
        m = {"id": self.n, "method": method, "params": params or {}}
        if session and self.session:
            m["sessionId"] = self.session
        self.w.write(json.dumps(m).encode() + b"\0")
        while True:
            msg = self._read()
            if msg.get("id") == self.n:
                if "error" in msg:
                    raise RuntimeError("%s: %s" % (method, msg["error"]))
                return msg.get("result", {})
            self.events.append(msg)

    def js(self, expr):
        r = self.call("Runtime.evaluate", {"expression": expr, "returnByValue": True, "awaitPromise": True})
        if "exceptionDetails" in r:
            raise RuntimeError("js: %s -> %s" % (expr[:80], r["exceptionDetails"].get("text")))
        return r.get("result", {}).get("value")

    def wait(self, expr, timeout=8.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                if self.js(expr):
                    return True
            except RuntimeError as e:           # the page is navigating (start link -> /)
                if "navigated" not in str(e) and "context" not in str(e):
                    raise
            time.sleep(0.1)
        raise AssertionError("timeout waiting for: " + expr)

    def shot(self, path):
        data = self.call("Page.captureScreenshot", {"format": "png"})["data"]
        with open(path, "wb") as f:
            f.write(base64.b64decode(data))

    def close(self):
        try:
            self.call("Browser.close", session=False)
        except Exception:
            pass
        try:
            self.proc.wait(5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", help="directory for screenshots")
    a = ap.parse_args()
    exe = find_browser()
    if not exe or not (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")):
        print("SKIP: needs chromium and the desktop session (WAYLAND_DISPLAY)")
        return 0
    tmp = tempfile.mkdtemp(prefix="iv-ui-")
    desktop_env = dict(os.environ)            # chromium needs the real runtime dir (Wayland socket)
    os.environ["XDG_RUNTIME_DIR"] = tmp       # the test daemon gets its own (control socket)
    os.environ["XDG_CONFIG_HOME"] = tmp       # and its own settings file
    os.environ["XDG_DATA_HOME"] = tmp         # and backups
    app = App(mock=True, mock_approve="buttons", port=0, fill_mode="stub", notifier=lambda t, b: None, poll_s=0.3)
    app.start()
    assert wait_connected(app.devices)
    app.settings.update({"device_uid": "MOCK"})             # app gate: the mock is the owner's device
    cdp = Cdp(exe, os.path.join(tmp, "profile"), env=desktop_env)
    ok = False
    step = "start"
    try:
        tid = next(t["targetId"] for t in cdp.call("Target.getTargets", session=False)["targetInfos"]
                   if t["type"] == "page")
        cdp.session = cdp.call("Target.attachToTarget", {"targetId": tid, "flatten": True}, session=False)["sessionId"]
        for d in ("Runtime.enable", "Log.enable", "Page.enable"):
            cdp.call(d)
        shots = a.shots
        if shots:
            os.makedirs(shots, exist_ok=True)

        def shot(name):
            if shots:
                cdp.shot(os.path.join(shots, name + ".png"))

        def click(sel):
            cdp.js("document.querySelector(%s).click()" % json.dumps(sel))

        def text(sel):
            return cdp.js("document.querySelector(%s).textContent" % json.dumps(sel))

        def press_when_on_device(button="b4"):
            # mock_waiting is published under the button lock right before the board waits
            ev = app.bus.wait_for(lambda e: e["type"] == "mock_waiting" and e["data"].get("lines"), 6, mark[0])
            assert ev, "nothing reached the device"
            app.board.press(button)

        mark = [0]

        step = "open"
        cdp.call("Page.navigate", {"url": app.http.start_url("device")})
        cdp.wait("document.querySelector('#st-conn') && document.querySelector('#st-conn').textContent === 'Connected'")
        assert cdp.js("location.pathname + location.hash") == "/#device"
        shot("1-device")

        step = "allow"
        mark[0] = app.bus.last_id
        click("#btn-session")
        cdp.wait("!document.querySelector('#dev-confirm').hidden")
        shot("2-confirm")
        press_when_on_device()
        cdp.wait("document.querySelector('#st-sess').textContent === 'This computer allowed'")

        step = "vault list"
        click(".nav-item[data-view=vault]")
        cdp.wait("document.querySelector('#v-rows').textContent.includes('northwind-bank.localhost')")
        n0 = cdp.js("document.querySelectorAll('#v-rows tr').length")      # the demo vault may grow
        rows = lambda n: "document.querySelectorAll('#v-rows tr').length === %d" % n
        shot("3-vault")

        step = "add"
        click("#v-add")
        cdp.js("""(() => { const s = (id, v) => { document.getElementById(id).value = v; };
                  s('e-title', 'Shop'); s('e-user', 'me'); s('e-site', 'shop.localhost'); })()""")
        mark[0] = app.bus.last_id
        click("#e-save")
        cdp.wait("!document.querySelector('#e-confirm').hidden")
        shot("4-add-confirm")
        press_when_on_device()
        cdp.wait(rows(n0 + 1))
        assert "shop.localhost" in text("#v-rows")

        cdp.wait("document.querySelector('#v-editor').hidden")         # added -> editor closes

        step = "bad site"
        cdp.js("[...document.querySelectorAll('#v-rows tr')].find(r => r.textContent.includes('Shop')).click()")
        cdp.wait("document.querySelector('#e-head').textContent === 'Shop'")
        cdp.js("document.getElementById('e-site').value = 'https://evil.example/login'")
        click("#e-save")
        cdp.wait("!document.querySelector('#e-note').hidden && document.querySelector('#e-note').textContent.includes('only the host')")
        cdp.js("document.getElementById('e-site').value = 'shop.localhost'")

        step = "edit"
        cdp.js("document.getElementById('e-title').value = 'Shop renamed'")
        mark[0] = app.bus.last_id
        click("#e-save")
        press_when_on_device()
        cdp.wait("document.querySelector('#v-rows').textContent.includes('Shop renamed')")

        step = "totp"
        cdp.js("[...document.querySelectorAll('#v-rows tr')].find(r => r.textContent.includes('Shop renamed')).click()")
        cdp.wait("document.querySelector('#e-head').textContent === 'Shop renamed'")
        cdp.js("document.getElementById('e-otp').value = %s" % json.dumps(
            "otpauth://totp/Shop:me?secret=%s&issuer=Shop" % SECRET))
        mark[0] = app.bus.last_id
        click("#e-otp-btn")
        press_when_on_device()
        cdp.wait("document.querySelector('#e-otp').value === ''")
        cdp.wait("[...document.querySelectorAll('#v-rows tr')].find(r => r.textContent.includes('Shop renamed')).textContent.includes('2FA')")
        cdp.wait("document.querySelector('#e-totp-state').textContent.startsWith('set up')")   # editor refreshed
        shot("5-vault-edit")

        step = "delete"
        mark[0] = app.bus.last_id
        click("#e-delete")
        press_when_on_device()
        cdp.wait(rows(n0))
        cdp.wait("document.querySelector('#v-editor').hidden")

        step = "identity"
        click("#v-add")
        click("input[name=etype][value=identity]")
        cdp.js("""(() => { document.getElementById('e-title').value = 'Travel';
                  document.querySelector('#e-identity input[data-id=city]').value = 'Exampleton';
                  document.querySelector('input[name=eprof][value=work]').click(); })()""")
        mark[0] = app.bus.last_id
        click("#e-save")
        press_when_on_device()
        cdp.wait("document.querySelector('#v-rows').textContent.includes('Travel')")

        step = "card"
        click("#v-add")
        click("input[name=etype][value=card]")
        cdp.js("""(() => { const s = (id, v) => { document.getElementById(id).value = v; };
                  s('e-title', 'Shop Visa'); s('e-card-holder', 'A Person');
                  s('e-card-number', '4111 1111 1111 1111'); s('e-card-expiry', '12/29'); })()""")
        mark[0] = app.bus.last_id
        click("#e-save")
        press_when_on_device()
        cdp.wait("document.querySelector('#v-rows').textContent.includes('•••• 1111')")
        assert "CARD" in text("#v-rows")
        page = cdp.js("document.documentElement.outerHTML")
        assert "4111 1111 1111 1111" not in page and "4111111111111111" not in page, "card number left in the page"
        cdp.wait("document.querySelector('#e-card-number').value === ''")
        shot("5b-card")

        step = "pair"
        click(".nav-item[data-view=device]")
        mark[0] = app.bus.last_id
        click("#btn-pair")
        cdp.wait("/^\\d{3} \\d{3}$/.test(document.querySelector('#pair-sas').textContent)")
        shot("6-pair")
        press_when_on_device()
        cdp.wait("!document.querySelector('#pair-note').hidden")
        assert "Paired" in text("#pair-note")
        click("#pair-close")
        cdp.wait("document.querySelector('#tag-link').textContent === 'SECURE'")

        step = "sign-in flow"
        def flow_presses(n=3):
            for _ in range(n):                    # user name, password, 2FA: one hold each (without a flow grant)
                press_when_on_device()
                ev = app.bus.wait_for(lambda e: e["type"] == "flow_step", 8, mark[0])
                assert ev, "no flow step"
                mark[0] = ev["id"]

        mark[0] = app.bus.last_id
        cdp.js("fetch('/api/fill', {method: 'POST', headers: {'Content-Type': 'application/json', "
               "'X-InkVault': '1'}, body: JSON.stringify({delay: 0})}).then(r => r.status)")
        cdp.wait("!document.querySelector('#flow-card').hidden")
        cdp.wait("document.querySelector('#fl-now').textContent.includes('look at the device')")
        shot("7-flow-running")
        flow_presses()
        cdp.wait("document.querySelector('#fl-tag').textContent === 'signed in'", timeout=15)
        assert cdp.js("document.querySelectorAll('#fl-steps li').length") == 5
        assert "Confirmations on the device so far: 3" in text("#fl-holds")
        shot("7-flow-done")
        click("#fl-dismiss")
        cdp.wait("document.querySelector('#flow-card').hidden")

        step = "history"
        from inkvault_agent.link import MockDevice
        click(".nav-item[data-view=history]")
        cdp.wait("!document.querySelector('#au-read').disabled")
        click("#au-read")                                  # session already open: no device prompt
        if hasattr(MockDevice, "audit"):
            cdp.wait("document.querySelectorAll('#au-list li').length >= 3")
            assert "typed" in text("#au-list"), text("#au-list")
        else:
            cdp.wait("document.querySelector('#au-note').textContent.includes('cannot read the device log')")
        shot("7d-history")
        click(".nav-item[data-view=device]")

        step = "settings"
        click(".nav-item[data-view=settings]")
        cdp.wait("document.querySelectorAll('#ag-checks li').length > 0")
        click("input[name=model][value='0.6b']")
        end = time.monotonic() + 5                   # the POST is async: wait for the daemon to save it
        while app.settings.get("model") != "0.6b" and time.monotonic() < end:
            time.sleep(0.1)
        assert app.settings.get("model") == "0.6b", app.settings.get("model")
        cdp.wait("document.querySelector('input[name=model][value=\\'0.6b\\']').checked")
        assert cdp.js("document.querySelectorAll('#ds-tz_min option').length") == 105      # UTC−12:00 … UTC+14:00
        assert cdp.js("document.querySelector('#ds-tz_min option[value=\"60\"]').textContent") == "UTC+01:00"
        shot("7b-settings")

        step = "backup"
        click(".nav-item[data-view=backup]")
        cdp.wait("!document.querySelector('#bk-make').disabled")
        mark[0] = app.bus.last_id
        click("#bk-make")
        press_when_on_device()
        cdp.wait("document.querySelectorAll('#bk-list li').length === 1")
        n_before = len(app.ops.entries)
        merge_btn, replace_btn = "#bk-list button:nth-of-type(1)", "#bk-list button:nth-of-type(2)"
        cdp.js("document.querySelector('%s').click()" % merge_btn)            # arms: "Add the new entries?"
        cdp.wait("document.querySelector('%s').textContent.includes('Add the new')" % merge_btn)
        mark[0] = app.bus.last_id
        cdp.js("document.querySelector('%s').click()" % merge_btn)
        press_when_on_device()
        cdp.wait("document.querySelector('#bk-note').textContent.startsWith('Merged: 0 ')")   # nothing new in it
        assert len(app.ops.entries) == n_before
        cdp.js("document.querySelector('%s').click()" % replace_btn)          # arms: "Replace all entries?"
        cdp.wait("document.querySelector('%s').textContent.includes('Replace')" % replace_btn)
        shot("7c-backup")
        mark[0] = app.bus.last_id
        cdp.js("document.querySelector('%s').click()" % replace_btn)
        press_when_on_device()
        cdp.wait("document.querySelector('#bk-note').textContent.startsWith('Restored')")
        assert len(app.ops.entries) == n_before

        step = "lock"
        click(".nav-item[data-view=device]")
        click("#btn-lock")
        cdp.wait("document.querySelector('#tag-lock').textContent === 'locked'")
        click(".nav-item[data-view=vault]")
        cdp.wait("!document.querySelector('#v-locked').hidden")
        shot("8-locked")

        step = "gate"
        app.board.unlock()
        cdp.wait("document.querySelector('#tag-lock').textContent === 'unlocked'")
        app.settings.update({"device_uid": "00000000-00000000-00000001"})    # another InkVault was set up
        cdp.wait("!document.querySelector('#gate-card').hidden && document.querySelector('#view-vault').hidden")
        assert "Another InkVault" in text("#gate-h"), text("#gate-h")
        assert cdp.js("document.querySelector('#btn-fill').disabled")
        shot("8b-gate")
        click("#gate-replace")                                                  # arms
        cdp.wait("document.querySelector('#gate-replace').textContent.startsWith('Replace')")
        click("#gate-replace")
        cdp.wait("document.querySelector('#gate-card').hidden && !document.querySelector('#view-vault').hidden")
        assert app.settings.get("device_uid") == "MOCK", app.settings.get("device_uid")

        step = "pin off strip"
        assert cdp.js("document.querySelector('#pin-off').hidden")
        app.pin_off_declared = True
        app.settings.update({"model": app.settings.get("model")})               # any change re-sends the gate
        cdp.wait("!document.querySelector('#pin-off').hidden")
        app.pin_off_declared = False
        app.settings.update({"model": app.settings.get("model")})
        cdp.wait("document.querySelector('#pin-off').hidden")

        step = "setup"
        app.board.unlock()
        cdp.wait("document.querySelector('#tag-lock').textContent === 'unlocked'")
        cdp.js("location.hash = '#setup'")
        cdp.wait("!document.querySelector('#view-setup').hidden && !document.querySelector('#s1-next').disabled")
        shot("9-setup-1")
        click("#s1-next")
        cdp.wait("!document.querySelector('#step-2').hidden && !document.querySelector('#s2-next').hidden")  # paired before
        click("#s2-next")
        mark[0] = app.bus.last_id
        click("#s3-load")
        press_when_on_device()                     # ALLOW HOST? (the session ended with the lock)
        cdp.wait("!document.querySelector('#s3-note').hidden && document.querySelector('#s3-note').textContent.includes('Demo entries')")
        shot("10-setup-3")
        click("#s3-load")                          # now "Next"
        cdp.wait("!document.querySelector('#step-4').hidden")
        mark[0] = app.bus.last_id
        cdp.js("fetch('/api/fill', {method: 'POST', headers: {'Content-Type': 'application/json', "
               "'X-InkVault': '1'}, body: JSON.stringify({delay: 0})}).then(r => r.status)")
        flow_presses()
        cdp.wait("!document.querySelector('#s4-done').hidden", timeout=15)
        shot("11-setup-4")
        click("#s4-finish")
        cdp.wait("!document.querySelector('#view-device').hidden")

        step = "secrets"
        html = cdp.js("document.documentElement.outerHTML")
        assert SECRET not in html and "otpauth://totp/Shop" not in html, "secret left in the page"
        assert SECRET not in json.dumps(app.bus.since(0)), "secret in events"
        assert "4111111111111111" not in html and "4111111111111111" not in json.dumps(app.bus.since(0)), "card number"


        step = "console"
        bad = [e for e in cdp.events if e.get("method") in ("Log.entryAdded", "Runtime.exceptionThrown")
               or (e.get("method") == "Runtime.consoleAPICalled" and e["params"].get("type") == "error")]
        bad = [e for e in bad if not (e.get("method") == "Log.entryAdded" and e["params"]["entry"]["level"] in ("verbose", "info"))]
        # a 409 is the API refusing bad input on purpose (the "bad site" step); anything else counts
        bad = [e for e in bad if not (e.get("method") == "Log.entryAdded" and e["params"]["entry"].get("source") == "network"
                                      and "409" in e["params"]["entry"].get("text", ""))]
        assert not bad, "console errors: %s" % json.dumps(bad)[:600]
        ok = True
    except Exception as e:
        print("FAIL at %s: %s" % (step, e))
        try:
            with open(os.path.join(tmp, "chromium.log"), errors="replace") as f:
                print("".join(l for l in f.readlines()[-15:] if "gl_" not in l and "EGL" not in l))
        except OSError:
            pass
    finally:
        cdp.close()
        app.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    print("UI check: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
