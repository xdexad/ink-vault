"""What the hotkeys do when inkvaultd is not running (instead of nothing).

- open (Ctrl+Shift+P): start inkvaultd — the systemd user unit when it is installed, otherwise the daemon
  from this same code tree, detached — wait for its control socket, then open the app window. If that fails,
  a notification says why and how to start it by hand.
- fill (Ctrl+Alt+P): never starts anything on its own (the fill would come too late for the focused window):
  a notification says the app is not running and that Ctrl+Shift+P starts it.
"""
import os
import shutil
import subprocess
import sys
import time

from . import ctl
from .filljob import notify

START_WAIT_S = 20
UNIT = "inkvaultd"


def _unit_installed():
    if not shutil.which("systemctl"):
        return False
    try:
        r = subprocess.run(["systemctl", "--user", "cat", UNIT], capture_output=True, timeout=5)
        return r.returncode == 0
    except Exception:
        return False


def _log_path():
    rt = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
    return os.path.join(rt, "inkvaultd-hotkey.log")


def start_daemon():
    """-> (ok, how). Starts inkvaultd in the background; does not wait."""
    why = None
    if _unit_installed():
        try:
            r = subprocess.run(["systemctl", "--user", "start", UNIT], capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                return True, "started %s.service" % UNIT
            why = r.stderr.strip() or "systemctl --user start %s failed" % UNIT
        except Exception as e:
            why = "systemctl failed: %s" % e
        # the unit could not start (no user manager / failed unit) -> start the daemon directly instead
    ok, how = _start_direct()
    return ok, (how if not why else "%s; %s" % (why, how))


def _start_direct():
    env = dict(os.environ)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # .../host (the code tree in use)
    env["PYTHONPATH"] = here + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    try:
        fd = os.open(_log_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        subprocess.Popen([sys.executable, "-m", "inkvault_app", "daemon"], env=env, cwd=here,
                         stdin=subprocess.DEVNULL, stdout=fd, stderr=fd, start_new_session=True)
        os.close(fd)
    except OSError as e:
        return False, "could not start the daemon: %s" % e
    return True, "started the daemon (log %s)" % _log_path()


def wait_ready(timeout=START_WAIT_S):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if ctl.call({"cmd": "status"}, timeout=3).get("ok"):
                return True
        except OSError:
            pass
        time.sleep(0.4)
    return False


def daemon_down(what, req, notifier=notify, starter=start_daemon, ready=wait_ready):
    """The control socket did not answer. -> exit code (0 ok)."""
    if what == "fill":
        notifier("InkVault — not filled", "The InkVault app is not running. Press Ctrl+Shift+P to start it.")
        return 2
    if what != "open":
        return 2
    ok, how = starter()
    if not ok:
        notifier("InkVault did not start", "%s. Start it by hand: python3 -m inkvault_app daemon" % how)
        print("inkvaultd did not start: %s" % how, file=sys.stderr)
        return 2
    notifier("InkVault is starting", "For the device (%s). Opening the app in a moment… "
             "Without a device: inkvault daemon --mock --open" % how)
    if not ready():
        notifier("InkVault did not start", "No answer from inkvaultd after %d s (%s)." % (START_WAIT_S, how))
        return 2
    try:
        resp = ctl.call(req, timeout=30)
    except OSError as e:
        notifier("InkVault", "Started, but the window could not be opened: %s" % e)
        return 2
    if resp.get("ok"):
        return 0
    notifier("InkVault", resp.get("error") or resp.get("message") or "the window could not be opened")
    return 1
