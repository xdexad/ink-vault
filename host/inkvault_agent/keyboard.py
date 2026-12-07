"""Pre-fill check: the active keyboard layout must be US.

The device is a USB keyboard that sends US key codes. Under another active layout (Russian, German,
Dvorak, US-International with dead keys, an input method, ...) every typed secret comes out wrong and
nobody notices. So before the device is asked for anything - a normal fill and every page of a
sign-in flow - the agent reads the active layout and stops with plain words when it is not plain US.

    active_layout()  -> Layout(name, source, note)   name: "us", "ru", "us+intl", "ibus:mozc-jp" or None
    problem(device)  -> None (go on) or the message for the owner

Where the layout comes from:
- INKVAULT_KEYBOARD_LAYOUT (override, e.g. "us"; "off" disables the check);
- GNOME: `gsettings get org.gnome.desktop.input-sources mru-sources`, first entry = the active source;
  when that list is empty, `sources` [`current`];
- labwc / wlroots: XKB_DEFAULT_LAYOUT (+ XKB_DEFAULT_VARIANT) of this process, else of the labwc
  environment file (~/.config/labwc/environment, /etc/xdg/labwc/environment). Several layouts
  ("us,ru") cannot be told apart from outside the compositor: unknown.
- anything else: unknown.

Unknown never blocks (the check must not lock anyone out of a working setup). Mock devices do not type
through the host keyboard, so they are not checked.
"""
import os
import re
import subprocess
from collections import namedtuple

Layout = namedtuple("Layout", "name source note")

US = "us"
ENV_OVERRIDE = "INKVAULT_KEYBOARD_LAYOUT"
LABWC_ENV_FILES = ("~/.config/labwc/environment", "/etc/xdg/labwc/environment")
GSETTINGS_SCHEMA = "org.gnome.desktop.input-sources"
MESSAGE = "Switch the keyboard layout to English (US) — InkVault types as a US keyboard"

_SOURCE = re.compile(r"\(\s*'([^']*)'\s*,\s*'([^']*)'\s*\)")


def _run(cmd, timeout=2.0):
    """stdout of a short command, None when it is missing / fails / hangs."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


def _read(path):
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            return f.read()
    except OSError:
        return None


def parse_sources(text):
    """GVariant a(ss) text -> [(type, id)]: "[('xkb', 'us'), ('ibus', 'mozc-jp')]" -> two tuples."""
    return _SOURCE.findall(text or "")


def source_name(src):
    kind, ident = src
    return ident if kind == "xkb" else "%s:%s" % (kind, ident)


def gnome_layout(run=_run):
    mru = run(["gsettings", "get", GSETTINGS_SCHEMA, "mru-sources"])
    if mru is None:
        return Layout(None, "gnome", "gsettings not readable")
    srcs = parse_sources(mru)
    if srcs:
        return Layout(source_name(srcs[0]), "gnome", "mru-sources")
    srcs = parse_sources(run(["gsettings", "get", GSETTINGS_SCHEMA, "sources"]))
    if not srcs:                       # no input sources configured: GNOME uses the system layout
        return Layout(None, "gnome", "no input sources")
    cur = re.search(r"(\d+)\s*$", (run(["gsettings", "get", GSETTINGS_SCHEMA, "current"]) or "").strip())
    i = int(cur.group(1)) if cur else 0
    return Layout(source_name(srcs[i if i < len(srcs) else 0]), "gnome", "sources[current]")


def env_file_value(text, key):
    """KEY=value from a labwc environment file (last one wins, quotes stripped, comments ignored)."""
    val = None
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].strip()
        if line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        if k.strip() == key:
            val = v.strip().strip("'\"")
    return val


def xkb_layout(layouts, variants, source):
    names = [x.strip() for x in (layouts or "").split(",")]
    if len([n for n in names if n]) != 1 or len(names) != 1:
        return Layout(None, source, "several layouts (%s): the active one is not visible" % layouts)
    variant = (variants or "").split(",")[0].strip()
    return Layout(names[0] + ("+" + variant if variant else ""), source, "XKB_DEFAULT_LAYOUT")


def wlroots_layout(env, read=_read):
    if env.get("XKB_DEFAULT_LAYOUT"):
        return xkb_layout(env["XKB_DEFAULT_LAYOUT"], env.get("XKB_DEFAULT_VARIANT"), "env")
    for path in LABWC_ENV_FILES:
        text = read(path)
        if text is None:
            continue
        layout = env_file_value(text, "XKB_DEFAULT_LAYOUT")
        if layout:
            return xkb_layout(layout, env_file_value(text, "XKB_DEFAULT_VARIANT"), path)
    return Layout(None, "wlroots", "XKB_DEFAULT_LAYOUT not set")


def active_layout(env=None, run=_run, read=_read):
    env = os.environ if env is None else env
    override = (env.get(ENV_OVERRIDE) or "").strip()
    if override:
        if override.lower() in ("off", "skip", "none", "0"):
            return Layout(None, "override", "check disabled")
        return Layout(override, "override", ENV_OVERRIDE)
    desktop = (env.get("XDG_CURRENT_DESKTOP") or "").lower()
    if "gnome" in desktop:
        return gnome_layout(run)
    if env.get("XKB_DEFAULT_LAYOUT") or any(d in desktop for d in ("labwc", "wlroots", "sway", "wayfire")) \
            or (not desktop and env.get("WAYLAND_DISPLAY")):
        return wlroots_layout(env, read)
    return Layout(None, "unknown", "desktop %r" % (desktop or "-"))


def types_on_this_keyboard(device):
    """False for mock devices: they never type through the host keyboard (the e2e mock writes into its own sink)."""
    try:
        from .link import MockDevice
    except Exception:                  # noqa: BLE001
        MockDevice = ()
    for _ in range(4):                 # wrappers (the app's mock board, test / harness wrappers) keep it in _dev / dev
        try:
            flag = device.__dict__.get("types_as_keyboard", getattr(type(device), "types_as_keyboard", None))
        except AttributeError:         # an object without __dict__
            flag = None
        if flag is not None:
            return bool(flag)
        if MockDevice and isinstance(device, MockDevice):
            return False
        inner = getattr(device, "__dict__", {}).get("_dev") or getattr(device, "__dict__", {}).get("dev")
        if inner is None:
            return True
        device = inner
    return True


def problem(device=None, layout_fn=None):
    """None when typing may go on (US, unknown, or a mock device); else the message for the owner."""
    if device is not None and not types_on_this_keyboard(device):
        return None
    lay = (layout_fn or active_layout)()
    if lay.name is None or lay.name == US:
        return None
    return "%s (active now: %s). Nothing was typed." % (MESSAGE, lay.name)
