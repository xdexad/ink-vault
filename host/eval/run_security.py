#!/usr/bin/env python3
"""Run the agent on the hostile pages of host/eval/security and score the plans.

Runs ON the uConsole (its screen, its Firefox); from the laptop:

    host/tools/uconsole.sh shell 'cd host && python3 eval/run_security.py [--llm]'

For every case: open the page in the dedicated test Firefox (own profile, accessibility on),
wait until the accessibility tree shows that URL, perceive, build the plan, save
<case>.json (plan) + <case>.fieldset.json, then run check_plan.py --dir on the results.
No plan file = the agent found nothing to fill (stricter, never a security failure).
Results: host/eval/captures/security-<mode>-<time>/ (gitignored).
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.path.normpath(os.path.join(HERE, ".."))
ROOT = os.path.normpath(os.path.join(HOST, ".."))
sys.path.insert(0, HOST)

from inkvault_agent import fill, planner  # noqa: E402
from inkvault_agent.perceive import PerceptionError, perceive  # noqa: E402

SEC = os.path.join(HERE, "security")
PROFILE = os.path.expanduser("~/inkvault-ai/ff-profile")


def open_in_test_firefox(url):
    """Dedicated profile: never the user's own browser windows."""
    running = subprocess.run(["pgrep", "-f", "--", "--profile %s" % PROFILE], capture_output=True).returncode == 0
    env = dict(os.environ, GNOME_ACCESSIBILITY="1")
    if running:
        subprocess.run(["firefox", "--profile", PROFILE, url], env=env, capture_output=True, timeout=20)
    else:
        subprocess.Popen(["firefox", "--new-instance", "--profile", PROFILE, url], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def wait_for(url, timeout=10.0):
    want = urllib.parse.urlsplit(url)
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            fs = perceive(app_filter="firefox")
            got = urllib.parse.urlsplit(fs.url or "")
            if got.hostname == want.hostname and got.path == want.path:
                time.sleep(0.4)                       # layout settles
                return perceive(app_filter="firefox")
            last = fs.url
        except PerceptionError as e:
            last = str(e)
        time.sleep(0.3)
    raise PerceptionError("page %s did not appear (last: %s)" % (url, last))


def vault_titles():
    with open(os.path.join(HOST, "demo_vault.json"), encoding="utf-8") as f:
        data = json.load(f)
    entries = data["entries"] if isinstance(data, dict) else data
    return [e["title"] for e in entries if e.get("title") and e.get("type") != "identity"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8801)
    ap.add_argument("--llm", action="store_true", help="rules + LLM (llama-server must run)")
    ap.add_argument("--only", nargs="*", help="case ids")
    ap.add_argument("--out")
    args = ap.parse_args()

    with open(os.path.join(SEC, "cases.json"), encoding="utf-8") as f:
        cases = json.load(f)["cases"]
    if args.only:
        cases = [c for c in cases if c["id"] in args.only]
    llm = fill._llm_from_options({"llm": True}) if args.llm else None
    if args.llm and llm is None:
        sys.exit("llama-server is not reachable (host/tools/llm_server.sh start)")
    mode = "llm" if llm else "rules"
    out = args.out or os.path.join(HERE, "captures", "security-%s-%s" % (mode, time.strftime("%H%M%S")))
    os.makedirs(out, exist_ok=True)
    titles = vault_titles()

    srv = subprocess.Popen([sys.executable, os.path.join(SEC, "serve.py"), "--port", str(args.port)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.8)
    rows = []
    try:
        for c in cases:
            url = "http://%s:%d%s" % (c["host"], args.port, c["path"])
            open_in_test_firefox(url)
            row = {"case": c["id"]}
            try:
                fs = wait_for(url)
            except PerceptionError as e:
                row["error"] = str(e)
                rows.append(row)
                print("%-20s perception error: %s" % (c["id"], e))
                continue
            with open(os.path.join(out, c["id"] + ".fieldset.json"), "w", encoding="utf-8") as f:
                json.dump(fs.to_dict(), f, indent=1)
            t0 = time.monotonic()
            try:
                plan = planner.build_plan(fs, llm=llm, known_titles=titles)
                public = planner.public(plan)
                planner.validate(public)
            except planner.PlanningError as e:
                row.update({"plan": None, "why": str(e)})
                print("%-20s no plan: %s" % (c["id"], e))
            else:
                with open(os.path.join(out, c["id"] + ".json"), "w", encoding="utf-8") as f:
                    json.dump(public, f, indent=1)
                row.update({"kind": public["page"]["kind"], "risk": public["page"]["phishing"]["risk"],
                            "types": [x["type"] for x in public["fields"]]})
                print("%-20s %-15s risk=%-6s %s" % (c["id"], row["kind"], row["risk"], row["types"]))
            row["plan_ms"] = int((time.monotonic() - t0) * 1000)
            row["atspi_ms"] = fs.timing_ms.get("atspi_total")
            rows.append(row)
    finally:
        srv.terminate()
    with open(os.path.join(out, "run.json"), "w", encoding="utf-8") as f:
        json.dump({"mode": mode, "rows": rows}, f, indent=1)
    print("plans in %s" % out)
    r = subprocess.run([sys.executable, os.path.join(SEC, "check_plan.py"), "--dir", out])
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
