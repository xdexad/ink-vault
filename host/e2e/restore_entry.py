#!/usr/bin/env python3
"""Put a demo vault password back on the device after a change-password SAVE test (runs on the uConsole).

    python3 host/e2e/restore_entry.py "DevHub"

Reads the synthetic password of that title from host/demo_vault.json and PUTs only the password field
(tag 3, entry type 0 = keep) on the device entry with the same title. The device asks twice (session,
then the change): prints "@@PENDING" each time, so the harness presses B4. Never prints the value.
"""
import json
import os
import sys

HOST = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HOST)

from inkvault_agent.link import Device  # noqa: E402


def main():
    title = sys.argv[1]
    with open(os.path.join(HOST, "demo_vault.json"), encoding="utf-8") as f:
        entry = next(e for e in json.load(f)["entries"] if e.get("title") == title)
    dev = Device.open()
    try:
        pend = lambda: print("@@PENDING", flush=True)  # noqa: E731
        info = dev.info()
        if not info.get("session"):
            dev.session(on_pending=pend)
        eid = next(e[0] for e in dev.entries() if e[3] == title)
        dev.put(eid, 0, [(3, entry["password"].encode())], on_pending=pend)
        print("@@RESULT restored the password of %r (entry #%d, %d characters)" % (title, eid, len(entry["password"])),
              flush=True)
    finally:
        dev.close()


if __name__ == "__main__":
    main()
