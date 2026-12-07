#!/usr/bin/env python3
"""Live check of an intent command on the uConsole with the MockDevice (no board).

    host/tools/uconsole.sh shell 'cd host && python3 eval/live_intent.py "log me into DevHub"'

Until the link library has Device.get(), the mock here answers GET from the synthetic demo vault
(title + URL only). The browser is the dedicated test profile (accessibility on); demo sites run
on port 8800, so the vault URL is mapped to http://<host>:8800/ for this check.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from inkvault_agent import intents  # noqa: E402
from inkvault_agent.link import MockDevice  # noqa: E402
from inkvault_agent.urls import domain_of  # noqa: E402

PROFILE = os.path.expanduser("~/inkvault-ai/ff-profile")


class DemoMock(MockDevice):
    def get(self, eid):
        with open(os.path.join(HERE, "..", "demo_vault.json"), encoding="utf-8") as f:
            entries = json.load(f)["entries"]
        e = entries[eid - 1]
        url = e.get("url") or ""
        if domain_of(url):
            url = "http://%s:8800/" % domain_of(url)
        return {"title": e.get("title"), "url": url}


def main():
    text = sys.argv[1] if len(sys.argv) > 1 else "log me into DevHub"
    os.environ.setdefault("INKVAULT_BROWSER", "env GNOME_ACCESSIBILITY=1 firefox --profile %s" % PROFILE)
    dev = DemoMock(approve=True)
    res = intents.run_intent(dev, text, options={"llm": True, "app": "firefox", "out": print})
    print("RESULT:", res.status, "|", res.message)
    for s in res.steps:
        print("  step:", s.status, s.plan["page"]["kind"] if s.plan else "-", s.timing_ms)


if __name__ == "__main__":
    main()
