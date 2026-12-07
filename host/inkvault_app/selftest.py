"""`python3 -m inkvault_app selftest`: a quick check of an installation without hardware.

Starts the daemon with the mock device and the synthetic demo vault in a temporary directory (nothing in the
user's settings or runtime directory), lets the mock device allow this computer, reads the entry list and the
app gate, then stops. No window, no network, no device.
"""
import os
import shutil
import sys
import tempfile
import time


def run():
    tmp = tempfile.mkdtemp(prefix="iv-selftest-")          # short path: the control socket must fit
    saved = {k: os.environ.get(k) for k in ("XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME")}
    for k in saved:
        os.environ[k] = tmp
    os.chmod(tmp, 0o700)
    app = None
    ok, step = False, "start"
    try:
        from .daemon import App
        from .devicemgr import wait_connected
        app = App(mock=True, mock_approve="allow", port=0, fill_mode="stub", llm=False, flows=False,
                  notifier=lambda t, b: None, poll_s=0.2)
        app.start()
        step = "mock device"
        assert wait_connected(app.devices, 5), "the mock device did not connect"
        step = "device gate"
        end = time.monotonic() + 5
        while app.gate()["state"] != "ok" and time.monotonic() < end:
            time.sleep(0.1)
        assert app.gate()["state"] == "ok", app.gate()["state"]
        step = "entry list"
        started, msg = app.ops.start("session", {})
        assert started, msg
        end = time.monotonic() + 10
        while app.ops.current and time.monotonic() < end:
            time.sleep(0.1)
        n = len(app.ops.entries)
        assert n > 0, "no entries from the demo vault"
        step = "api"
        assert app.http.port > 0 and "gate" in app.snapshot()
        print("InkVault self-test: PASS (mock device, %d demo entries, local API on 127.0.0.1:%d)" % (
            n, app.http.port))
        ok = True
    except Exception as e:
        print("InkVault self-test: FAIL at %s: %s" % (step, e), file=sys.stderr)
    finally:
        if app is not None:
            app.stop()
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(tmp, ignore_errors=True)
    return 0 if ok else 1
