"""Open the app window: `chromium --app` with a throw-away profile on the desktop session.

The window gets its own throw-away profile in $XDG_RUNTIME_DIR/inkvault/chromium (tmpfs, gone at
logout), so the user's Chromium profile is never touched and no history or cookies are kept.
That profile also keeps the session cookie away from the user's normal browser: cookies are not
isolated by port, so the app cookie must never live in a profile that visits other sites.

The one-time start link is not put on the command line, where `ps` would show it: it goes
into a bootstrap page in the 0700 runtime directory (file mode 0600) that redirects to it; the page
is deleted a few seconds later, and the link itself is single use.
"""
import os
import html
import secrets
import shutil
import subprocess
import threading

from .ctl import ensure_runtime_dir

BROWSERS = ("chromium", "chromium-browser", "google-chrome")


def find_firefox():
    """Firefox under any of its distro names (Debian ships firefox-esr)."""
    for b in ("firefox", "firefox-esr"):
        p = shutil.which(b)
        if p:
            return p
    return None


def find_browser():
    for b in BROWSERS:
        p = shutil.which(b)
        if p:
            return p
    return None


FIREFOX_PREFS = {   # the throw-away Firefox profile: no first-run pages, no telemetry, no saved data
    "browser.shell.checkDefaultBrowser": False, "browser.startup.homepage_override.mstone": "ignore",
    "browser.aboutwelcome.enabled": False, "datareporting.policy.dataSubmissionEnabled": False,
    "datareporting.healthreport.uploadEnabled": False, "toolkit.telemetry.enabled": False,
    "app.update.enabled": False, "browser.sessionstore.resume_from_crash": False,
    "signon.rememberSignons": False, "browser.formfill.enable": False, "places.history.enabled": False,
    "browser.tabs.warnOnClose": False, "browser.toolbars.bookmarks.visibility": "never",
}


def open_window(url, width=1220, height=680):
    """Start the app window detached; returns (ok, message). The URL is never logged.
    Chromium (--app window) when installed, else Firefox with its own throw-away profile."""
    exe = find_browser()
    if not exe:
        return _open_firefox(url, width, height)
    env = desktop_env()
    if not env.get("WAYLAND_DISPLAY") and not env.get("DISPLAY"):
        return False, "no desktop session (WAYLAND_DISPLAY / DISPLAY not set)"
    rt = ensure_runtime_dir()
    profile = os.path.join(rt, "chromium")
    os.makedirs(profile, mode=0o700, exist_ok=True)
    boot = _bootstrap_page(rt, url)
    args = [exe, "--app=file://" + boot, "--user-data-dir=" + profile, "--class=InkVault",
            "--window-size=%d,%d" % (width, height),
            # the hint alone picks X11 on the uConsole (no DISPLAY there): name the platform
            "--ozone-platform=" + ("wayland" if env.get("WAYLAND_DISPLAY") else "x11"),
            "--no-first-run", "--no-default-browser-check", "--disable-sync",
            "--disable-features=Translate,MediaRouter", "--password-store=basic"]
    subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    return True, "app window opened"


def _open_firefox(url, width, height):
    """Firefox fallback (e.g. a laptop without Chromium). A separate profile in the 0700 runtime directory keeps the
    app cookie out of the user's normal Firefox; the one-time link goes through the bootstrap page."""
    exe = find_firefox()
    if not exe:
        return False, "no browser for the app window (install chromium, or firefox)"
    env = desktop_env()
    if not env.get("WAYLAND_DISPLAY") and not env.get("DISPLAY"):
        return False, "no desktop session (WAYLAND_DISPLAY / DISPLAY not set)"
    rt = ensure_runtime_dir()
    if exe.startswith("/snap/") or os.path.exists("/snap/bin/firefox"):
        # the Firefox snap cannot read $XDG_RUNTIME_DIR: its own common dir instead (0700, only this user)
        rt = os.path.join(os.path.expanduser("~"), "snap", "firefox", "common", "inkvault")
        os.makedirs(rt, mode=0o700, exist_ok=True)
        os.chmod(rt, 0o700)
    profile = os.path.join(rt, "firefox")
    os.makedirs(profile, mode=0o700, exist_ok=True)
    for name in os.listdir(profile):           # no cookie or session from an earlier start (new token anyway)
        if name.startswith(("cookies.sqlite", "sessionstore", "webappsstore.sqlite")) or name == "sessionstore-backups":
            p = os.path.join(profile, name)
            shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else _unlink(p)
    import json
    with open(os.path.join(profile, "user.js"), "w") as f:
        for k, v in FIREFOX_PREFS.items():
            f.write("user_pref(%s, %s);\n" % (json.dumps(k), json.dumps(v)))
    boot = _bootstrap_page(rt, url)
    args = [exe, "--new-instance", "--profile", profile, "--width", str(width), "--height", str(height),
            "file://" + boot]
    subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True)
    return True, "app window opened (Firefox)"


DEMO_PAGE = "http://northwind-bank.localhost:8800/"     # fixed: the API never opens a given URL
DEMO_CHECK = "http://127.0.0.1:8800/"


def open_demo_page():
    """First run, step 4: the demo login page in Firefox with accessibility on (the fill agent reads
    fields through AT-SPI). Returns (ok, message)."""
    import urllib.request
    try:
        urllib.request.urlopen(DEMO_CHECK, timeout=1.5).close()
    except Exception:
        return False, "The demo pages are not running: start them with `inkvault demo` (or python3 demo/server.py)."
    exe = find_firefox()
    if not exe:
        return False, "Firefox not found"
    env = desktop_env()
    env["GNOME_ACCESSIBILITY"] = "1"
    subprocess.Popen([exe, "--new-window", DEMO_PAGE], env=env, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    return True, "Opened %s in Firefox." % DEMO_PAGE


def desktop_env():
    """The environment for desktop programs. Under systemd --user the daemon may start before the
    session exported WAYLAND_DISPLAY: then use the compositor socket in the runtime directory."""
    env = dict(os.environ)
    rt = env.get("XDG_RUNTIME_DIR") or "/run/user/%d" % os.getuid()
    env.setdefault("XDG_RUNTIME_DIR", rt)
    if not env.get("WAYLAND_DISPLAY") and not env.get("DISPLAY"):
        try:
            socks = sorted(n for n in os.listdir(rt) if n.startswith("wayland-") and not n.endswith(".lock"))
        except OSError:
            socks = []
        if socks:
            env["WAYLAND_DISPLAY"] = socks[0]
        elif os.path.exists("/tmp/.X11-unix/X0"):          # an X11 session the user manager did not import
            env["DISPLAY"] = ":0"
            for xa in (os.path.join(rt, "gdm", "Xauthority"), os.path.expanduser("~/.Xauthority")):
                if not env.get("XAUTHORITY") and os.path.exists(xa):
                    env["XAUTHORITY"] = xa
    if not env.get("DBUS_SESSION_BUS_ADDRESS") and os.path.exists(os.path.join(rt, "bus")):
        env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + os.path.join(rt, "bus")
    return env


def _bootstrap_page(rt, url, keep_s=15):
    path = os.path.join(rt, "open-%s.html" % secrets.token_hex(8))
    page = ('<!doctype html><meta charset="utf-8"><title>InkVault</title>'
            '<meta http-equiv="refresh" content="0;url=%s">' % html.escape(url, quote=True))
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(page)
    t = threading.Timer(keep_s, _unlink, (path,))
    t.daemon = True
    t.start()
    return path


def _unlink(path):
    try:
        os.unlink(path)
    except OSError:
        pass
