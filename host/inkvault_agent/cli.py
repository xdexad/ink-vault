"""Command line of the host agent (development; the resident daemon uses the library).

    python -m inkvault_agent fields [--delay 3] [--app firefox] [--json]
    python -m inkvault_agent focus f1 [--delay 3] [--app firefox]
    python -m inkvault_agent plan [--delay 3] [--app firefox] [--no-llm]
    python -m inkvault_agent fill [--mock] [--dry-run] [--delay 3] [--app firefox] [--no-llm]
    python -m inkvault_agent do "log me into DevHub" [--mock]
    python -m inkvault_agent signin [--mock] [--delay 3]     multi-step sign-in in the active window
    python -m inkvault_agent enroll [--mock] [--bind host]
    python -m inkvault_agent doctor

`--delay` gives you time to click into the target window. `--app` picks a window of that
application even when it is not the active one (handy over ssh).
"""
import argparse
import json
import sys
import time

from . import fill as fillmod
from . import planner
from .perceive import PerceptionError, focus, perceive


def _countdown(delay):
    if delay > 0:
        sys.stderr.write("reading the active window in %.0f s — click into it now\n" % delay)
        time.sleep(delay)


def print_fieldset(fs, out=sys.stdout):
    w = out.write
    w("app:    %s (%s)\n" % (fs.app_name, fs.app_kind))
    w("window: %s\n" % fs.window_title)
    if fs.url:
        w("url:    %s\ndomain: %s\n" % (fs.url, fs.domain))
    if fs.headings:
        w("headings: %s\n" % " | ".join(fs.headings))
    w("fields (%d, %d hidden skipped):\n" % (len(fs.fields), fs.skipped_hidden))
    for f in fs.fields:
        w("  %-4s %-8s type=%-8s label=%r%s%s near=%r path=%s\n" % (
            f.id, f.role, f.input_type or "-", f.best_label(),
            " placeholder=%r" % f.placeholder if f.placeholder else "",
            " required" if f.required else "", f.near_text, f.path))
    for warn in fs.warnings:
        w("warning: %s\n" % warn)
    w("timing: %s\n" % ", ".join("%s=%s" % kv for kv in fs.timing_ms.items()))


def cmd_fields(args):
    _countdown(args.delay)
    fs = perceive(app_filter=args.app)
    if args.json:
        json.dump(fs.to_dict(), sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        print_fieldset(fs)
    return 0


def cmd_focus(args):
    _countdown(args.delay)
    fs = perceive(app_filter=args.app)
    focus(fs, args.field)
    print("focused %s (%s)" % (args.field, fs.field_by_id(args.field).best_label()))
    return 0


def cmd_plan(args):
    _countdown(args.delay)
    fs = perceive(app_filter=args.app)
    llm = None if args.no_llm else fillmod._llm_from_options({})
    try:
        plan = planner.build_plan(fs, llm=llm)
    except planner.PlanningError as e:
        sys.stderr.write("inkvault-agent: %s\n" % e)
        return 1
    public = planner.public(plan)
    try:
        checked = planner.validate(public)
        sys.stderr.write("plan valid%s\n" % ("" if checked else " (wire check only: jsonschema missing)"))
    except planner.PlanningError as e:
        sys.stderr.write("plan INVALID: %s\n" % e)
    json.dump(public, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    if args.explain:
        for fid, why in plan["_explain"].items():
            sys.stderr.write("  %s: %s\n" % (fid, why))
    return 0


def cmd_fill(args):
    from .link import LinkError, MockDevice
    if args.mock:
        dev = MockDevice()
    else:
        from .link import Device
        try:
            dev = Device.open()
        except LinkError as e:
            sys.stderr.write("inkvault-agent: %s (use --mock to try without the device)\n" % e)
            return 2
    if args.delay:
        _countdown(args.delay)
    try:
        res = fillmod.run_fill(dev, options={"app": args.app, "llm": not args.no_llm,
                                             "dry_run": args.dry_run,
                                             "out": lambda s: sys.stderr.write(s + "\n")})
    finally:
        try:
            dev.close()
        except Exception:
            pass
    print(res.message)
    sys.stderr.write("timing: %s\n" % ", ".join("%s=%s" % kv for kv in res.timing_ms.items()))
    if args.dry_run and res.plan:
        json.dump(res.plan, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    return 0 if res.ok else 1


def cmd_do(args):
    from . import intents
    from .link import LinkError, MockDevice
    if args.mock:
        dev = MockDevice()
    else:
        from .link import Device
        try:
            dev = Device.open()
        except LinkError as e:
            sys.stderr.write("inkvault-agent: %s (use --mock to try without the device)\n" % e)
            return 2
    try:
        res = intents.run_intent(dev, args.text, options={
            "llm": not args.no_llm, "browser": args.browser, "app": args.app,
            "out": lambda s: sys.stderr.write(s + "\n")})
    finally:
        try:
            dev.close()
        except Exception:
            pass
    print(res.message)
    return 0 if res.ok else 1


def cmd_enroll(args):
    from . import enroll
    from .link import LinkError, MockDevice
    if args.mock:
        dev = MockDevice()
    else:
        from .link import Device
        try:
            dev = Device.open()
        except LinkError as e:
            sys.stderr.write("inkvault-agent: %s (use --mock to try without the device)\n" % e)
            return 2
    if args.delay:
        _countdown(args.delay)
    try:
        res = enroll.run_enroll(dev, options={"bind": args.bind, "out": lambda s: sys.stderr.write(s + "\n")})
    finally:
        try:
            dev.close()
        except Exception:
            pass
    print(res.message)
    return 0 if res.ok else 1


def cmd_signin(args):
    from . import flow
    from .link import LinkError, MockDevice
    if args.mock:
        dev = MockDevice()
    else:
        from .link import Device
        try:
            dev = Device.open()
        except LinkError as e:
            sys.stderr.write("inkvault-agent: %s (use --mock to try without the device)\n" % e)
            return 2
    if args.delay:
        _countdown(args.delay)
    try:
        res = flow.run_flow(dev, options={"llm": not args.no_llm, "app": args.app,
                                          "out": lambda s: sys.stderr.write(s + "\n")})
    finally:
        try:
            dev.close()
        except Exception:
            pass
    for r in res.steps:
        sys.stderr.write("  %-16s %-10s %s\n" % (r.kind, r.action, r.domain or ""))
    print(res.message)
    return 0 if res.ok else 1


def cmd_doctor(args):
    info = fillmod.doctor()
    if args.json:
        json.dump(info, sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    for c in info["checks"]:
        print("%s  %s%s" % ("ok" if c["ok"] else "--", c["text"], "" if c["ok"] else "\n      fix: " + c["fix"]))
    print("perception: %s · planner: %s" % (", ".join(info["perception"]) or "none", info["planner"]))
    print(info["summary"])
    return 0 if info["perception"] else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="inkvault-agent", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("fields", help="show what perception sees in the active window")
    p.add_argument("--delay", type=float, default=0)
    p.add_argument("--app", help="application name filter, e.g. firefox")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_fields)

    p = sub.add_parser("focus", help="focus one field (test of the focus path)")
    p.add_argument("field", help="field id from `fields`, e.g. f1")
    p.add_argument("--delay", type=float, default=0)
    p.add_argument("--app")
    p.set_defaults(func=cmd_focus)

    p = sub.add_parser("plan", help="build and validate a fill plan for the active window")
    p.add_argument("--delay", type=float, default=0)
    p.add_argument("--app")
    p.add_argument("--no-llm", action="store_true", help="rules only")
    p.add_argument("--explain", action="store_true", help="why each field got its type")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("fill", help="fill the active window through the device")
    p.add_argument("--mock", action="store_true", help="MockDevice (synthetic vault) instead of the board")
    p.add_argument("--dry-run", action="store_true", help="plan only, send nothing")
    p.add_argument("--delay", type=float, default=0)
    p.add_argument("--app")
    p.add_argument("--no-llm", action="store_true")
    p.set_defaults(func=cmd_fill)

    p = sub.add_parser("do", help='run a command, e.g. "log me into DevHub"')
    p.add_argument("text")
    p.add_argument("--mock", action="store_true")
    p.add_argument("--no-llm", action="store_true")
    p.add_argument("--browser", help="command that opens a URL (default $INKVAULT_BROWSER or firefox)")
    p.add_argument("--app", help="window filter while waiting for the page, e.g. firefox")
    p.set_defaults(func=cmd_do)

    p = sub.add_parser("signin", help="multi-step sign-in in the active window (identifier, password, 2FA ...)")
    p.add_argument("--mock", action="store_true")
    p.add_argument("--no-llm", action="store_true")
    p.add_argument("--app")
    p.add_argument("--delay", type=float, default=0)
    p.set_defaults(func=cmd_signin)

    p = sub.add_parser("enroll", help="store the 2FA QR code shown on the screen on the device")
    p.add_argument("--mock", action="store_true")
    p.add_argument("--bind", help="host name or app:<id> to bind the code to (default: the page's domain)")
    p.add_argument("--delay", type=float, default=0)
    p.set_defaults(func=cmd_enroll)

    p = sub.add_parser("doctor", help="what works on this machine")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_doctor)

    args = ap.parse_args(argv)
    try:
        sys.exit(args.func(args))
    except PerceptionError as e:
        sys.stderr.write("inkvault-agent: %s\n" % e)
        sys.exit(2)
