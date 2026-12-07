"""Tiny field-type classifier (training option B): a multinomial logistic regression over hashed
n-gram features of a field's label, placeholder, id, input type and nearby text.

Pure Python (stdlib only): the same code trains on any machine and predicts on the uConsole in well
under a millisecond per field, with no model server and no extra RAM. It is asked only for fields the
rules leave open, and - like the LLM - it can never give a secret type to a non-password input
(planner.llm_type_allowed).

    clf = FieldClassifier.load()            # host/inkvault_agent/data/fieldclf.json
    clf.predict(field) -> (type, probability)
"""
import json
import math
import os
import re
import zlib
from array import array

from .rules import norm

CLASSES = ["username", "email", "totp", "given_name", "family_name", "full_name", "street", "city",
           "postal_code", "country", "phone", "birth_date", "id_number", "other"]
BUCKETS = 1 << 17
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "fieldclf.json")
MIN_PROB = 0.6           # below this the classifier abstains
OVERRIDE_PROB = 0.85     # to correct a weak rule guess the classifier must be this sure
VETO_PROB = MIN_PROB     # to leave a bare "date input" empty (types less: measured free on held-out v1)


def veto_date_guess(guess, ctype, prob):
    """True when the rules' only reason for birth_date is the date input type and the classifier is
    sure the field is something else (an expiry, renewal or delivery date): leave it empty."""
    return (guess.type == "birth_date" and guess.why == "date input" and ctype == "other"
            and prob >= VETO_PROB)


def _words(s):
    return re.findall(r"[a-z0-9]+", norm(s))


def _id_words(s):
    s = re.sub(r"([a-z])([A-Z])", r"\1 \2", s or "")
    return [w for w in re.split(r"[^a-zA-Z0-9]+", s.lower()) if w]


def features(label="", placeholder="", name="", html_id="", input_type="", role="text", near="", heading=""):
    """Feature strings of one field (no values, only how the field is named)."""
    out = []
    main = _words(" ".join(x for x in (label, name, placeholder) if x))
    for w in main:
        out.append("w:" + w)
        b = "<" + w + ">"
        for n in (3, 4, 5):
            for i in range(len(b) - n + 1):
                out.append("c%d:%s" % (n, b[i:i + n]))
    for a, b in zip(main, main[1:]):
        out.append("b:%s_%s" % (a, b))
    if label and placeholder:
        out.append("has:both")
    elif placeholder and not label:
        out.append("has:placeholder_only")
    for w in _id_words(html_id):
        out.append("id:" + w)
    out.append("t:" + (input_type or "text").lower())
    out.append("r:" + (role or "text"))
    for w in _words(near)[:8]:
        out.append("n:" + w)
    for w in _words(heading)[:6]:
        out.append("h:" + w)
    if not main:
        out.append("nolabel")
    return out


def field_features(f):
    return features(f.label, f.placeholder, f.name if f.name != f.label else "", f.html_id, f.input_type,
                    f.role, f.near_text, f.heading)


def hashed(feats):
    return sorted({zlib.crc32(x.encode("utf-8")) & (BUCKETS - 1) for x in feats})


class FieldClassifier:
    def __init__(self, weights=None, bias=None):
        self.weights = weights or {c: {} for c in CLASSES}       # class -> {bucket: weight}
        self.bias = bias or {c: 0.0 for c in CLASSES}

    # -- prediction ---------------------------------------------------------------------------

    def probs(self, idx):
        scores = {c: self.bias[c] + sum(self.weights[c].get(i, 0.0) for i in idx) for c in CLASSES}
        m = max(scores.values())
        ex = {c: math.exp(s - m) for c, s in scores.items()}
        z = sum(ex.values())
        return {c: v / z for c, v in ex.items()}

    def predict_features(self, feats):
        p = self.probs(hashed(feats))
        c = max(p, key=p.get)
        return c, p[c]

    def predict(self, field):
        return self.predict_features(field_features(field))

    # -- storage -------------------------------------------------------------------------------

    def save(self, path=MODEL_PATH, prune=1e-3):
        data = {"version": 1, "buckets": BUCKETS, "classes": CLASSES,
                "bias": {c: round(b, 4) for c, b in self.bias.items()},
                "weights": {c: {str(i): round(w, 4) for i, w in ws.items() if abs(w) >= prune}
                            for c, ws in self.weights.items()}}
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))

    @classmethod
    def load(cls, path=MODEL_PATH):
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if data.get("buckets") != BUCKETS or data.get("classes") != CLASSES:
            raise ValueError("field classifier model does not match this code")
        return cls({c: {int(i): w for i, w in ws.items()} for c, ws in data["weights"].items()}, data["bias"])


def train(examples, epochs=6, lr=0.5, l2=1e-6, seed=7, log=None):
    """examples: [(feature strings, class)]. Multinomial logistic regression, SGD with AdaGrad,
    dense per-class arrays during training (pure Python)."""
    import random
    rnd = random.Random(seed)
    data = [(hashed(f), CLASSES.index(c)) for f, c in examples]
    k = len(CLASSES)
    W = [array("f", bytes(4 * BUCKETS)) for _ in range(k)]
    G = [array("f", bytes(4 * BUCKETS)) for _ in range(k)]
    b = [0.0] * k
    gb = [1e-8] * k
    for ep in range(epochs):
        rnd.shuffle(data)
        loss = 0.0
        for idx, y in data:
            s = [b[c] + sum(W[c][i] for i in idx) for c in range(k)]
            m = max(s)
            e = [math.exp(v - m) for v in s]
            z = sum(e)
            p = [v / z for v in e]
            loss -= math.log(max(p[y], 1e-12))
            for c in range(k):
                g = p[c] - (1.0 if c == y else 0.0)
                if abs(g) < 1e-4:
                    continue
                Wc, Gc = W[c], G[c]
                for i in idx:
                    gi = g + l2 * Wc[i]
                    Gc[i] += gi * gi
                    Wc[i] -= lr * gi / math.sqrt(Gc[i] + 1e-8)
                gb[c] += g * g
                b[c] -= lr * g / math.sqrt(gb[c])
        if log:
            log("epoch %d loss %.4f" % (ep + 1, loss / max(1, len(data))))
    weights = {CLASSES[c]: {i: float(W[c][i]) for i in range(BUCKETS) if W[c][i] != 0.0} for c in range(k)}
    return FieldClassifier(weights, {CLASSES[c]: b[c] for c in range(k)})
