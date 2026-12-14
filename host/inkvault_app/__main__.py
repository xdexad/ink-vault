"""python3 -m inkvault_app daemon|ctl|open|fill|status — see __init__.py."""
import argparse
import json
import sys

from . import ctl
from .daemon import DEFAULT_PORT


def main(argv=None):
    p = argparse.ArgumentParser(prog="inkvault_app", description="InkVault daemon and app")
    sub = p.add_subparsers(dest="what")

    d = sub.add_parser("daemon", help="run inkvaultd (the only owner of the device)")
    d.add_argument("--mock", action="store_true", help="MockDevice with the synthetic demo vault")
    d.add_argument("--mock-approve", choices=("buttons", "allow", "deny"), default="buttons",
                   help="mock confirmations: wait for `ctl press b4|b1` (default), or always allow/deny")
    d.add_argument("--fill", choices=("agent", "stub"), default="agent",
                   help="agent = inkvault_agent run_fill(); stub = fixed demo plan (mock only)")
    d.add_argument("--no-llm", action="store_true", help="rules-only planner")
    d.add_argument("--no-auto-open", action="store_true",
                   help="do not open the app window when the device is plugged in")
    d.add_argument("--pin-off", action="store_true",
                   help="the device is a debug build without a PIN: show the 'debug: PIN off' banner")
    d.add_argument("--single-page", action="store_true", help="one page per hotkey press (no sign-in flows)")
    d.add_argument("--llm-model", choices=("1.7b", "0.6b"), help="start llama-server with this model")
    d.add_argument("--port", type=int, default=DEFAULT_PORT, help="HTTP port on 127.0.0.1")
    d.add_argument("--device", help="serial port (default: find by VID:PID)")
    d.add_argument("--open", action="store_true", help="open the app window after start")
    d.add_argument("-v", "--verbose", action="store_true", help="print the event log")

    c = sub.add_parser("ctl", help="send a command to the running daemon")
    c.add_argument("cmd", choices=("status", "fill", "open", "doctor", "llm", "press", "plug", "unplug",
                                   "unlock", "connect", "disconnect", "session", "vault", "lock", "pair", "stop", "resume",
                                   "remember", "note", "quit"))
    c.add_argument("arg", nargs="?", help="llm: start|stop; press: b4|b1; open: device|vault|history|settings; "
                                          "note: the status page's note (empty: clear it)")
    c.add_argument("--delay", type=float, default=0)
    c.add_argument("--model", default="1.7b")

    sub.add_parser("selftest", help="quick check without hardware (mock device, temporary directory)")
    sub.add_parser("open", help="open the app window (same as ctl open)")
    sub.add_parser("fill", help="fill the active window (same as ctl fill; what the hotkey runs)")
    sub.add_parser("status", help="daemon state (same as ctl status)")

    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-") and argv[0] not in ("-h", "--help"):
        argv = ["daemon"] + argv
    a = p.parse_args(argv)
    if a.what == "daemon":
        from .daemon import run
        return run(a)
    if a.what == "selftest":
        from .selftest import run as selftest
        return selftest()

    if a.what in ("open", "fill", "status"):
        req = {"cmd": a.what}
    else:
        req = {"cmd": a.cmd}
        if a.cmd == "fill":
            req["delay"] = a.delay
        elif a.cmd == "llm":
            req.update(action=a.arg or "start", model=a.model)
        elif a.cmd == "press":
            req["button"] = a.arg or ""
        elif a.cmd == "open" and a.arg:
            req["view"] = a.arg
        elif a.cmd in ("plug", "unplug"):
            req = {"cmd": "plug", "present": a.cmd == "plug"}
        elif a.cmd in ("session", "lock", "pair"):
            req = {"cmd": "op", "kind": a.cmd}
        elif a.cmd == "vault":
            req = {"cmd": "status"}
        elif a.cmd == "note":
            req["text"] = a.arg or ""
    try:
        resp = ctl.call(req, timeout=30)
    except OSError as e:
        if a.what in ("open", "fill"):              # the hotkeys: start / explain instead of doing nothing
            from .launcher import daemon_down
            return daemon_down(a.what, req)
        print("inkvaultd is not running (%s): start it with `python3 -m inkvault_app daemon`" % e,
              file=sys.stderr)
        return 2
    if a.what == "ctl" and a.cmd == "vault":
        for e in resp.get("vault", {}).get("entries", []):
            print("%4d  %-9s %-24s %-28s %s" % (e["id"], e["type"], e["title"], e.get("site") or "",
                                                 e.get("user") or e.get("profile") or ""))
    elif req["cmd"] == "status":
        print(json.dumps(resp, indent=2))
    else:
        print(resp.get("message") or resp.get("error") or json.dumps(resp))
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
