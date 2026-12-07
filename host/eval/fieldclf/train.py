#!/usr/bin/env python3
"""Train + evaluate the tiny field classifier (stdlib only). Rebuild:

    cd host && nice -n 19 python3 eval/fieldclf/train.py [--n 30000] [--out inkvault_agent/data/fieldclf.json]

Reports on the HELD-OUT set (phrasings never seen in training): rules alone, classifier alone, and
rules first + classifier for what the rules leave open (what the agent does). Writes metrics.json.
"""
import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import gen  # noqa: E402
from inkvault_agent import fieldclf, rules  # noqa: E402
from inkvault_agent.model import Field  # noqa: E402


def as_field(kw):
    return Field(id="f0", role=kw["role"], name=kw["name"], label=kw["label"], placeholder=kw["placeholder"],
                 input_type=kw["input_type"], html_id=kw["html_id"], heading=kw["heading"], near_text=kw["near"])


def rules_guess(kw):
    return rules.classify_text(as_field(kw))


def rules_type(kw):
    return rules_guess(kw).type


def agent_type(g, c0, p):
    """Exactly what planner.build_plan does with the rules' guess and the classifier (without the LLM):
    the classifier fills gaps (never other / totp), and may only veto a bare "date input" birth_date."""
    if g.type is None:
        return c0 if p >= fieldclf.MIN_PROB and c0 not in ("other", "totp") else None
    if fieldclf.veto_date_guess(g, c0, p):
        return "other"
    return g.type


def evaluate(clf, data):
    n = len(data)
    ok = {"rules": 0, "clf": 0, "rules+clf": 0, "rules+clf+override": 0, "agent": 0}
    answered = {"rules": 0, "clf": 0, "rules+clf": 0, "rules+clf+override": 0, "agent": 0}
    per_type = {}
    per_type_agent = {}
    t0 = time.perf_counter()
    for kw, y in data:
        g = rules_guess(kw)
        r = g.type
        c0, p = clf.predict_features(fieldclf.features(**kw))
        c = c0 if p >= fieldclf.MIN_PROB else None
        both = r if r is not None else c
        over = both
        if r is not None and g.confidence < 0.7 and p >= fieldclf.OVERRIDE_PROB and c0 not in ("other", "totp"):
            over = c0
        ag = agent_type(g, c0, p)
        da = per_type_agent.setdefault(y, [0, 0])
        da[0] += 1
        da[1] += (ag or "other") == y
        for k, v in (("rules", r), ("clf", c), ("rules+clf", both), ("rules+clf+override", over), ("agent", ag)):
            if v is not None:
                answered[k] += 1
            ok[k] += (v or "other") == y           # an abstention counts as "other" (nothing typed)
        d = per_type.setdefault(y, [0, 0])
        d[0] += 1
        d[1] += (over or "other") == y
    dt = (time.perf_counter() - t0) / n * 1000
    return {"n": n, "accuracy": {k: round(v / n, 4) for k, v in ok.items()},
            "answered": {k: round(v / n, 4) for k, v in answered.items()},
            "per_type_override": {t: round(v[1] / v[0], 3) for t, v in sorted(per_type.items())},
            "per_type_agent": {t: round(v[1] / v[0], 3) for t, v in sorted(per_type_agent.items())},
            "ms_per_field_incl_rules": round(dt, 3)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=30000)
    ap.add_argument("--heldout", type=int, default=4000)
    ap.add_argument("--epochs", type=int, default=6)
    ap.add_argument("--lr", type=float, default=0.5)
    ap.add_argument("--l2", type=float, default=1e-6)
    ap.add_argument("--grid", action="store_true", help="pick epochs / lr / l2 on a validation split")
    ap.add_argument("--eval-only", action="store_true", help="evaluate the existing model, no training")
    ap.add_argument("--data", choices=("v1", "v2"), default="v2", help="training data: v1 or v1 + new screens (v2)")
    ap.add_argument("--baseline", help="previous model file: evaluated on the same sets for old vs new")
    ap.add_argument("--share", type=float, default=None, help="v2: scenario examples per v1 example (default gen.SCENARIO_SHARE)")
    ap.add_argument("--out", default=fieldclf.MODEL_PATH)
    ap.add_argument("--metrics", default=os.path.join(HERE, "metrics.json"))
    a = ap.parse_args()
    def report(clf):
        return {"heldout_v1": evaluate(clf, gen.dataset(a.heldout, "heldout", seed=2)),
                "heldout_new_screens": evaluate(clf, gen.scenario_set(2000, "heldout", seed=2))}

    if a.eval_only:
        print(json.dumps(report(fieldclf.FieldClassifier.load(a.out)), indent=1))
        return
    make = (lambda n, split, seed: gen.dataset_v2(n, split, seed, a.share)) if a.data == "v2" else gen.dataset
    t0 = time.time()
    train = [(fieldclf.features(**kw), y) for kw, y in make(a.n, "train", seed=1)]
    held = make(a.heldout, "heldout", seed=2)
    print("data: %d train, %d held-out (%.1f s)" % (len(train), len(held), time.time() - t0), flush=True)
    if a.grid:
        val = make(2000, "heldout", seed=5)                 # validation: held-out wording, other seed
        best = None
        for ep in (2, 3, 6):
            for lr in (0.2, 0.5):
                for l2 in (1e-6, 1e-4, 1e-3):
                    c = fieldclf.train(train, epochs=ep, lr=lr, l2=l2)
                    acc = evaluate(c, val)["accuracy"]["rules+clf"]
                    print("grid epochs=%d lr=%.1f l2=%g -> val %.4f" % (ep, lr, l2, acc), flush=True)
                    if best is None or acc > best[0]:
                        best = (acc, ep, lr, l2)
        a.epochs, a.lr, a.l2 = best[1], best[2], best[3]
        print("chosen epochs=%d lr=%.1f l2=%g" % (a.epochs, a.lr, a.l2), flush=True)
    clf = fieldclf.train(train, epochs=a.epochs, lr=a.lr, l2=a.l2, log=lambda s: print(s, flush=True))
    print("trained in %.0f s" % (time.time() - t0), flush=True)
    clf.save(a.out)
    clf = fieldclf.FieldClassifier.load(a.out)
    m = {"data": a.data, "share": a.share if a.share is not None else getattr(gen, "SCENARIO_SHARE", 0),
         "train": len(train), "epochs": a.epochs, "lr": a.lr, "l2": a.l2,
         "model_bytes": os.path.getsize(a.out), "train_seconds": round(time.time() - t0),
         "heldout": evaluate(clf, held),
         "train_fit": evaluate(clf, make(2000, "train", seed=3))}
    m.update(report(clf))
    if a.baseline:
        m["baseline"] = report(fieldclf.FieldClassifier.load(a.baseline))
    with open(a.metrics, "w") as f:
        json.dump(m, f, indent=1)
    print(json.dumps(m, indent=1))


if __name__ == "__main__":
    main()
