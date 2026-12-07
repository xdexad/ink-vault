"""Planner latency and agreement: rules only vs rules + LLM (whatever llama-server is running).

    cd host && python3 eval/bench_planner.py [--runs 5] [--llm-url http://127.0.0.1:8081]

Uses the synthetic field sets of the demo pages (the same as the unit tests), so it runs
without a browser. For every page it times the rules-only plan and one forced LLM call,
and reports whether the LLM's field types agree with the expected ones (numbers for the
slides: p50/p95 latency, agreement).
"""
import argparse
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from inkvault_agent import planner, rules  # noqa: E402
from inkvault_agent.llm import Llm  # noqa: E402
from inkvault_agent.tests import test_planner as T  # noqa: E402

CASES = [
    ("northwind login", T.NORTHWIND, ["username", "password"], "login"),
    ("devhub login (placeholders)", T.DEVHUB, ["username", "password"], "login"),
    ("2fa code", T.TOTP, ["totp"], "totp"),
    ("change password", T.CHANGE_NW, ["current_password", "new_password", "new_password"], "change_password"),
    ("checkout standard", T.checkout(T.STANDARD), T.IDENTITY_ORDER, "identity_form"),
    ("checkout uk", T.checkout(T.UK), T.IDENTITY_ORDER, "identity_form"),
    ("checkout us", T.checkout(T.US), T.IDENTITY_ORDER, "identity_form"),
    ("checkout placeholders", T.checkout(T.SHORT, placeholders=True), T.IDENTITY_ORDER, "identity_form"),
]


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100.0 * (len(xs) - 1))))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--llm-url", default=os.environ.get("INKVAULT_LLM_URL", "http://127.0.0.1:8081"))
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    llm = Llm(args.llm_url, timeout=120)
    have_llm = llm.available()
    report = {"llm_url": args.llm_url, "llm": have_llm, "cases": []}
    rules_ms, llm_ms = [], []
    rules_ok = llm_fields_ok = llm_fields_total = llm_kind_ok = 0
    for name, fs, expect, kind in CASES:
        times = []
        for _ in range(args.runs):
            t0 = time.perf_counter()
            plan = planner.build_plan(fs)
            times.append((time.perf_counter() - t0) * 1000)
        got = [f["type"] for f in plan["fields"]]
        rules_ok += got == expect and plan["page"]["kind"] == kind
        rules_ms += times
        case = {"case": name, "rules_ms_p50": round(statistics.median(times), 2),
                "rules_ok": got == expect}
        if have_llm:
            guesses = rules.classify(fs)
            lt = []
            ans = None
            for _ in range(max(1, args.runs // 2)):
                t0 = time.perf_counter()
                ans = llm.classify(fs, None, None)          # forced: no rule hints
                lt.append((time.perf_counter() - t0) * 1000)
            llm_ms += lt
            want = {f.id: t for f, t in zip([f for f, g in zip(fs.fields, guesses)
                                             if g.type not in (None, "other")], expect)}
            fields = (ans or {}).get("fields", {})
            ok = sum(1 for fid, t in want.items() if fields.get(fid) == t)
            llm_fields_ok += ok
            llm_fields_total += len(want)
            llm_kind_ok += (ans or {}).get("page_kind") == kind
            case.update({"llm_ms_p50": round(statistics.median(lt)), "llm_fields_ok": "%d/%d" % (ok, len(want)),
                         "llm_kind": (ans or {}).get("page_kind"), "llm_looks_like": (ans or {}).get("looks_like")})
        report["cases"].append(case)
    report["rules"] = {"p50_ms": round(pct(rules_ms, 50), 2), "p95_ms": round(pct(rules_ms, 95), 2),
                       "cases_ok": "%d/%d" % (rules_ok, len(CASES))}
    if have_llm:
        report["llm_only"] = {"p50_ms": round(pct(llm_ms, 50)), "p95_ms": round(pct(llm_ms, 95)),
                              "fields_ok": "%d/%d" % (llm_fields_ok, llm_fields_total),
                              "page_kind_ok": "%d/%d" % (llm_kind_ok, len(CASES))}
    if args.json:
        json.dump(report, sys.stdout, indent=2)
        print()
        return
    for c in report["cases"]:
        print("  %-28s %s" % (c["case"], " ".join("%s=%s" % (k, v) for k, v in c.items() if k != "case")))
    print("rules:   ", report["rules"])
    print("llm only:", report.get("llm_only", "llama-server not reachable"))


if __name__ == "__main__":
    main()
