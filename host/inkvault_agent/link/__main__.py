"""Command line for the link library (run from host/):

    python3 -m inkvault_agent.link info [--mock]
    python3 -m inkvault_agent.link fill PLAN.json [--mock] [--delay S] [--yes]
    python3 -m inkvault_agent.link load-vault [--vault host/demo_vault.json] [--base demo.example]

`fill` sends the plan, waits for the owner's decision on the device and then types every
non-"other" field in plan order, waiting --delay seconds before each one (time to focus the
field by hand; the real host agent focuses it itself).
"""
import argparse
import json
import sys
import time

from . import Device, LinkError, MockDevice, Refused, wire


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python3 -m inkvault_agent.link")
    ap.add_argument("cmd", choices=["info", "fill", "load-vault"])
    ap.add_argument("plan", nargs="?", help="fill plan v1 JSON file ('-' = stdin)")
    ap.add_argument("--mock", action="store_true", help="MockDevice with host/demo_vault.json")
    ap.add_argument("--vault", help="mock vault file")
    ap.add_argument("--yes", action="store_true", help="mock: allow without asking")
    ap.add_argument("--port", help="serial port of the device (default: find it)")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds before each field")
    ap.add_argument("--base", help="load-vault: demo domain for the *.localhost URLs (e.g. a public demo domain)")
    a = ap.parse_args(argv)

    dev = MockDevice(vault=a.vault, approve=True if a.yes else "ask") if a.mock else Device.open(a.port)
    try:
        if a.cmd == "info":
            for k, v in dev.info().items():
                print("%-14s %s" % (k, v))
            return 0
        if a.cmd == "load-vault":
            if a.mock:
                ap.error("load-vault needs the device")
            from .vault_loader import load
            n = load(dev, a.vault, on_pending=lambda: print("  confirm on the device: hold B4", flush=True),
                     base=a.base)
            print("%d entries added" % n)
            return 0
        if not a.plan:
            ap.error("fill needs a plan file")
        plan = json.load(sys.stdin if a.plan == "-" else open(a.plan, encoding="utf-8"))
        try:
            fs = dev.fill_begin(plan, on_pending=lambda: print("confirm on the device: hold B4 (B1 refuses)",
                                                               flush=True))
        except Refused as e:
            print("refused: %s (reason %d)" % (e, e.reason))
            return 2
        print("allowed: entry %r, %d fields" % (fs.entry_title, fs.n))
        with fs:
            for i, t in enumerate(fs.types):
                if not t:
                    continue
                time.sleep(a.delay)
                last = i == max(j for j, x in enumerate(fs.types) if x)
                submit = plan.get("submit") == "enter" and last
                ok = fs.type_field(i, after="none" if submit else None)
                print("  field %d %-16s %s" % (i, wire.FIELD_NAMES[t], "typed" if ok else "empty on the device"))
                if submit:
                    fs.submit()                        # Enter only after the last value (focus checked by the agent)
                    print("  submit (Enter)")
        return 0
    except (LinkError, wire.PlanError) as e:
        print("error: %s" % e)
        return 1
    finally:
        dev.close()


if __name__ == "__main__":
    raise SystemExit(main())
