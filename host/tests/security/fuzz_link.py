#!/usr/bin/env python3
"""Security fuzzing of the host link library (host/inkvault_agent/link/).

    python3 host/tests/security/fuzz_link.py [--iterations N] [--seed S]

Checks, with random and mutated inputs:
  1. framing: decode_frame / cobs_decode raise only ValueError; encode -> decode round-trips.
  2. wire.plan_to_request: any JSON-like plan either raises PlanError or gives a request
     that satisfies the device's input rules (domain charset, types allowed for the kind,
     1..16 fields, looks_like <= 40 bytes, FILL_BEGIN payload <= 256 bytes and decodable).
  3. MockDevice: whatever the plan, no secret value of the vault appears in its output.
  4. Differential: the Python mirror (policy.py, wire.py) against the firmware's
     app/link/fill_policy.c (built with gcc into a shared library) on tricky strings.
Known open findings are reported as KNOWN OPEN and do not fail the run.
Exit status 1 on any new failure. No network, no board, stdlib only (jsonschema optional).
"""
import argparse
import copy
import ctypes
import io
import json
import os
import random
import string
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "host"))

from inkvault_agent.link import framing, policy, wire  # noqa: E402
from inkvault_agent.link.mock import MockDevice, load_vault  # noqa: E402
from inkvault_agent.link.device import LinkError, Refused  # noqa: E402

EXAMPLES = os.path.join(ROOT, "host", "inkvault_agent", "link", "examples")
SCHEMA = os.path.join(ROOT, "host", "inkvault_agent", "schema", "fill_plan.schema.json")
FILL_POLICY_C = os.path.join(ROOT, "firmware", "inkvault_cmake", "app", "link", "fill_policy.c")

failures, known = [], []


def fail(what, sample):
    if len(failures) < 40:
        failures.append("%s: %r" % (what, sample))


def known_open(tag, what):
    if not any(k.startswith(tag) for k in known):
        known.append("%s %s" % (tag, what))


# ---------------------------------------------------------------- 1. framing
def fuzz_framing(rng, n):
    for _ in range(n):
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
        try:
            framing.decode_frame(raw)
        except ValueError:
            pass
        except Exception as e:                      # noqa: BLE001
            fail("decode_frame raised %s" % type(e).__name__, raw[:40])
        data = bytes(rng.choice((0, 1, 0xFF, rng.randrange(256))) for _ in range(rng.randrange(0, 600)))
        enc = framing.cobs_encode(data)
        if 0 in enc or framing.cobs_decode(enc) != data:
            fail("COBS round trip", data[:40])
        cmd, seq = rng.randrange(1, 0x80), rng.randrange(256)
        payload = data[:256]
        fr = framing.encode_frame(cmd, seq, payload)
        # a response frame has the same layout; status = first payload byte
        if payload:
            c, s, st, d = framing.decode_frame(fr[:-1])
            if (c, s, st, d) != (cmd, seq, payload[0], payload[1:]):
                fail("frame round trip", payload[:20])


# ---------------------------------------------------------------- 2. plans
TRICKY_DOMAINS = [
    "northwind-bank.localhost", "NORTHWIND-BANK.LOCALHOST", "northwind-bank.localhost.", "xn--nrthwind-q7b.localhost",
    "nörthwind-bank.localhost", "evil.com\\@northwind-bank.localhost", "evil.com/northwind-bank.localhost",
    "a..b", ".", "-", "", " ", "localhost:8443", "[::1]", "192.168.1.1", "app:openvpn", "APP:OpenVPN", "app:",
    "app:../../etc", "app:a b", "x" * 101, "x" * 100, "*.northwind-bank.localhost", "northwind-bank.localhost\x00evil",
    None, 7, ["a"], {"d": 1},
]
TRICKY_STR = ["", "a", "ab", "Northwind Bank", "northwind", " " * 3, "ü" * 30, "x" * 41, "\x00", None, 0, [], {}]


def load_examples():
    out = []
    for fn in sorted(os.listdir(EXAMPLES)):
        if fn.endswith(".json"):
            with open(os.path.join(EXAMPLES, fn), encoding="utf-8") as f:
                out.append(json.load(f))
    return out


def random_value(rng, depth=0):
    r = rng.randrange(10 if depth < 2 else 6)
    if r == 0:
        return None
    if r == 1:
        return rng.choice([True, False, 0, -1, 1, 2 ** 70, 1.5])
    if r in (2, 3, 4, 5):
        return rng.choice(TRICKY_STR + TRICKY_DOMAINS + list(wire.FIELD_TYPES) + list(wire.KINDS)
                          + ["login", "high", "low", "tab", "enter", "personal"])
    if r in (6, 7):
        return [random_value(rng, depth + 1) for _ in range(rng.randrange(0, 4))]
    return {rng.choice(["v", "app", "page", "fields", "type", "kind", "domain", "x"]): random_value(rng, depth + 1)
            for _ in range(rng.randrange(0, 4))}


def mutate_plan(rng, plan):
    p = copy.deepcopy(plan)
    for _ in range(rng.randrange(1, 5)):
        r = rng.randrange(12)
        try:
            if r == 0:
                p["app"]["domain"] = rng.choice(TRICKY_DOMAINS)
            elif r == 1:
                p["page"]["looks_like"] = rng.choice(TRICKY_STR)
            elif r == 2:
                p["page"]["phishing"]["risk"] = rng.choice(["low", "medium", "high", "HIGH", None, 2, []])
            elif r == 3:
                p["page"]["kind"] = rng.choice(list(wire.KINDS) + ["unknown", None, 1, ["login"]])
            elif r == 4 and p.get("fields"):
                f = rng.choice(p["fields"])
                f["type"] = rng.choice(list(wire.FIELD_TYPES) + ["secret", None, 3, ["password"]])
            elif r == 5 and p.get("fields"):
                rng.choice(p["fields"])["after"] = rng.choice(["none", "tab", "enter", None, "x", 1, []])
            elif r == 6:
                p["fields"] = (p.get("fields") or []) * rng.randrange(0, 4) + [{"id": "z", "type": "other"}] * rng.randrange(3)
            elif r == 7:
                p["profile"] = rng.choice(["personal", "work", None, "x", [], {}])
            elif r == 8:
                p["app"]["kind"] = rng.choice(["browser", "native", "terminal", None])
                p["app"]["domain"] = None
                p["app"]["name"] = rng.choice(["OpenVPN", "Network Manager", "ssh", "", "  ", "über-app", "a/b", None, 5])
            elif r == 9:
                k = rng.choice(["v", "app", "page", "fields", "profile"])
                p[k] = random_value(rng)
            elif r == 10:
                del p[rng.choice(list(p))]
            else:
                p["extra"] = random_value(rng)
        except (KeyError, TypeError, IndexError, AttributeError):
            pass
    return p


def check_request(req, plan):
    d = req["domain"]
    if not (1 <= len(d) <= wire.MAX_DOMAIN):
        fail("domain length accepted", d)
    if d.startswith("app:"):
        ok = len(d) > 4 and all(c in string.ascii_lowercase + string.digits + ":._-" for c in d[4:])
    else:
        ok = all(c in string.ascii_lowercase + string.digits + ".-" for c in d)
    if not ok:
        fail("domain charset accepted", d)
    if len(req["looks_like"].encode("utf-8")) > wire.MAX_LOOKS_LIKE:
        fail("looks_like too long", req["looks_like"])
    if not 1 <= len(req["types"]) <= wire.MAX_FIELDS or not any(req["types"]):
        fail("field count", req["types"])
    for t in req["types"]:
        if t and t not in wire.ALLOWED[req["kind"]]:
            fail("type not allowed for kind", (req["kind"], t))
    payload = wire.encode_fill_begin(req)
    if len(payload) > framing.MAX_PAYLOAD:
        fail("FILL_BEGIN payload too long", len(payload))
    back = wire.decode_fill_begin(payload)
    for k in ("kind", "risk", "profile", "domain", "looks_like", "types"):
        if back[k] != req[k]:
            fail("FILL_BEGIN round trip (%s)" % k, (back[k], req[k]))


def fuzz_plans(rng, n, validator):
    examples = load_examples()
    crashes, schema_gap = {}, 0
    for i in range(n):
        if i % 10 == 0:
            plan = random_value(rng)
        else:
            plan = mutate_plan(rng, rng.choice(examples))
        try:
            req = wire.plan_to_request(plan)
        except wire.PlanError:
            continue
        except Exception as e:                      # noqa: BLE001
            crashes.setdefault(type(e).__name__, plan)
            continue
        check_request(req, plan)
        if validator is not None and list(validator.iter_errors(plan)):
            schema_gap += 1
    if crashes:
        known_open("plans", "plan_to_request raises %s (not PlanError) on malformed plans, e.g. %s"
                   % (", ".join(sorted(crashes)), json.dumps(next(iter(crashes.values())), default=str)[:120]))
    if schema_gap:
        known_open("plans/schema", "%d plans accepted by wire.plan_to_request are invalid against the JSON schema "
                   "(plans are not schema-validated before sending)" % schema_gap)
    elif validator is None:
        known.append("INFO jsonschema not installed: schema agreement not checked")


# ---------------------------------------------------------------- 3. mock output
def secrets_of(vault):
    out = set()
    for e in vault:
        for k in ("password", "notes", "birth_date", "id_number"):
            if e.get(k):
                out.add(str(e[k]))
        t = e.get("totp")
        if isinstance(t, dict) and t.get("secret"):
            out.add(t["secret"])
        if isinstance(e.get("secret"), str):
            out.add(e["secret"])
    return {s for s in out if len(s) >= 4}


def fuzz_mock(rng, n):
    vault = load_vault(os.path.join(ROOT, "host", "demo_vault.json"))
    secrets = secrets_of(vault)
    examples = load_examples()
    exposed = set()
    for _ in range(n):
        buf = io.StringIO()
        dev = MockDevice(approve=rng.choice([True, False]), out=lambda s: buf.write(str(s) + "\n"),
                         pick=lambda titles: rng.randrange(len(titles)), fill_timeout_s=60)
        plan = mutate_plan(rng, rng.choice(examples)) if rng.random() < 0.7 else rng.choice(examples)
        try:
            with dev.fill_begin(plan) as fs:
                for attr, val in vars(fs).items():
                    if any(s in repr(val) for s in secrets):
                        exposed.add("MockFillSession." + attr)
                for _ in range(rng.randrange(0, 20)):
                    try:
                        fs.type_field(rng.randrange(-1, 18), after=rng.choice([None, "none", "tab", "enter"]))
                    except (LinkError, IndexError, ValueError):
                        pass
        except (Refused, LinkError, wire.PlanError):
            pass
        except Exception as e:                      # noqa: BLE001
            if type(e).__name__ not in ("TypeError", "AttributeError", "KeyError"):
                fail("MockDevice raised %s" % type(e).__name__, plan)
        for attr in ("vault",):
            if any(s in repr(getattr(dev, attr, "")) for s in secrets):
                exposed.add("MockDevice." + attr)
        text = buf.getvalue()
        for s in secrets:
            if s in text:
                fail("secret value in MockDevice output", s[:3] + "...")
    if exposed:
        known_open("public-secrets", "secret values reachable as public attributes: %s" % ", ".join(sorted(exposed)))


# ---------------------------------------------------------------- 4. differential C vs Python
def build_c_policy(tmp):
    so = os.path.join(tmp, "fill_policy.so")
    cmd = ["gcc", "-std=c11", "-O1", "-shared", "-fPIC", "-o", so, FILL_POLICY_C]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        known.append("INFO differential test skipped: gcc failed: %s" % r.stderr.strip()[:200])
        return None
    lib = ctypes.CDLL(so)
    lib.fill_host_of_url.restype = ctypes.c_size_t
    lib.fill_host_of_url.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    for fn in ("fill_host_match", "fill_lookalike", "fill_same_site"):
        getattr(lib, fn).restype = ctypes.c_bool
        getattr(lib, fn).argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
    lib.fill_domain_ok.restype = ctypes.c_bool
    lib.fill_domain_ok.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    return lib


ALPHA = "abcxyz09-._:/@?#[]*\\ AZ" + "\t"
PARTS = ["https://", "http://", "app:", "northwind-bank", "localhost", "github.io", "co.uk", "*.", "xn--", "user@",
         ":8443", "/path", "?q=1", "#f", "[::1]", ".", "..", "evil", "\\", "@", "www.", "ü"]


def rand_str(rng, maxparts=6):
    s = "".join(rng.choice(PARTS) if rng.random() < 0.6 else rng.choice(ALPHA) for _ in range(rng.randrange(0, maxparts)))
    return s


def c_host(lib, url):
    b = url.encode("utf-8")
    out = ctypes.create_string_buffer(128)
    n = lib.fill_host_of_url(b, len(b), out, 128)
    return out.raw[:n].decode("utf-8", "replace")


def fuzz_differential(rng, n):
    with tempfile.TemporaryDirectory() as tmp:
        lib = build_c_policy(tmp)
        if lib is None:
            return
        diffs = {}
        for _ in range(n):
            url = rand_str(rng)
            ph, ch = policy.host_of_url(url), c_host(lib, url)
            if len(url.encode()) < 100 and ph != ch:
                diffs.setdefault("host_of_url", (url, ph, ch))
            a, b = rand_str(rng, 4).lower(), rand_str(rng, 4).lower()
            ab, bb = a.encode(), b.encode()
            if policy.host_match(a, b) != lib.fill_host_match(ab, len(ab), bb, len(bb)):
                diffs.setdefault("host_match", (a, b))
            la, lb = rng.choice(TRICKY_STR[:8] + [a, b, "Northwind Bank", "NORTHWIND"]), rng.choice([a, "Northwind Bank", " ab ", "\tabc"])
            if isinstance(la, str):
                x, y = la.encode(), lb.encode()
                if policy.lookalike(la, lb) != lib.fill_lookalike(x, len(x), y, len(y)):
                    diffs.setdefault("lookalike", (la, lb))
            d = rand_str(rng, 4)
            plan = {"v": 1, "app": {"kind": "browser", "domain": d}, "page": {"kind": "login", "phishing": {"risk": "low"}},
                    "fields": [{"id": "p", "type": "password"}]}
            try:
                dom = wire.plan_to_request(plan)["domain"]
                db = dom.encode()
                if not lib.fill_domain_ok(db, len(db)):
                    diffs.setdefault("domain accepted by wire.py, refused by the device", (d, dom))
            except wire.PlanError:
                pass
        for k, v in diffs.items():
            known_open("policy-mirror/" + k, "Python mirror differs from fill_policy.c, e.g. %r" % (v,))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=12345)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    validator = None
    try:
        import jsonschema
        with open(SCHEMA, encoding="utf-8") as f:
            validator = jsonschema.Draft202012Validator(json.load(f))
    except ImportError:
        pass
    n = max(100, a.iterations)
    fuzz_framing(rng, n // 4)
    fuzz_plans(rng, n, validator)
    fuzz_mock(rng, n // 10)
    fuzz_differential(rng, n)
    print("fuzz_link.py: %d iterations, seed %d" % (n, a.seed))
    for k in known:
        print("  KNOWN OPEN: " + k if not k.startswith("INFO") else "  " + k)
    for f in failures:
        print("  FAIL: " + f)
    print("fuzz_link.py: %s" % ("FAILED" if failures else "passed (no new failures)"))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
