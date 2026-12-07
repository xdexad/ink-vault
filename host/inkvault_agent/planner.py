"""FieldSet -> fill plan v1 (schema/fill_plan.schema.json). Rules first, the LLM only for gaps.

The plan carries structure only (which field wants which kind of value); the device decides
whether anything is typed.
"""
import json
import os
import time

from . import phishing, rules

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema", "fill_plan.schema.json")
# Pages that are submitted with Enter. The agent never attaches Enter to a typed field (a page
# script could have moved the focus by then): the fill ends, the user presses Enter.
SUBMIT_KINDS = {"login", "totp", "change_password"}   # change password: the result is read after it
MAX_FIELDS = 16


class PlanningError(Exception):
    pass


class NotAllowed(PlanningError):
    """The page may not be filled at all (not a gap in understanding): no manual-mode hint."""


def card_origin_ok(url, domain):
    """A card only on https, or on a local demo host (*.localhost /
    *.test); never plain http to a real host and never an IP literal (the device sees no scheme)."""
    import ipaddress
    import re
    from urllib.parse import urlsplit
    host = (domain or "").lower().rstrip(".")
    if not host or not url:
        return False
    try:
        url_host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if url_host.strip("[]") != host.strip("[]"):
        return False                       # the domain must be the URL's own host
    try:
        ipaddress.ip_address(host.strip("[]"))
        return False
    except ValueError:
        pass
    if all(re.fullmatch(r"\d+|0x[0-9a-f]*", part) for part in host.split(".")):
        return False                       # numeric IPv4 spellings: 2130706433, 0x7f000001, 127.1
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".test"):
        return True
    return (url or "").lower().startswith("https://")


def load_schema():
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        return json.load(f)


def validate(plan):
    """Schema check (jsonschema) + the link library's own wire check. Raises PlanningError."""
    try:
        import jsonschema
    except ImportError:
        jsonschema = None
    if jsonschema is not None:
        try:
            jsonschema.validate(plan, load_schema())
        except jsonschema.ValidationError as e:
            raise PlanningError("plan violates the schema: %s" % e.message) from e
    if plan["page"]["kind"] != "unknown":
        from .link import wire
        try:
            wire.plan_to_request(plan)
        except wire.PlanError as e:
            raise PlanningError(str(e)) from e
    return jsonschema is not None


_CLF = []


def _classifier():
    """The field classifier model, loaded once (None if the model file is missing)."""
    if not _CLF:
        try:
            from .fieldclf import FieldClassifier
            _CLF.append(FieldClassifier.load())
        except (OSError, ValueError):
            _CLF.append(None)
    return _CLF[0]


def llm_type_allowed(f, t, fs):
    """Guard 3: the LLM may never turn a plain text box into a secret field."""
    if t in rules.CARD_TYPES or t == "cc_csc":
        return False                       # card fields only from the rules (card-number page)
    if t in rules.SECRET_TYPES:
        return rules.is_password_input(f)
    if f.role == "textarea":
        return t in ("street", "other")
    if t == "totp":
        return f.role == "text" and not rules.is_password_input(f)
    if rules.is_password_input(f):
        return t in rules.SECRET_TYPES or t == "other"
    return True


def check_overlap(fs, planned):
    """Refuse when two planned fields overlap by more than half (a transparent input
    laid over a real one)."""
    boxes = {f.id: f.bbox for f in fs.fields if f.bbox and len(f.bbox) == 4}
    ids = [p["id"] for p in planned if p["id"] in boxes]
    for i, a in enumerate(ids):
        ax, ay, aw, ah = boxes[a]
        for b in ids[i + 1:]:
            bx, by, bw, bh = boxes[b]
            ix = max(0, min(ax + aw, bx + bw) - max(ax, bx))
            iy = max(0, min(ay + ah, by + bh) - max(ay, by))
            smaller = min(aw * ah, bw * bh) or 1
            if ix * iy > smaller / 2:
                raise PlanningError("fields %s and %s lie on top of each other" % (a, b))


VISUAL_KINDS = {"login", "totp", "change_password"}
NO_PLAN_KINDS = {"captcha", "payment", "qr_login", "consent", "sms_code", "email_code", "security_question", "passkey",
                 "trust_device", "account_picker", "method_choice", "push_wait", "sso_choice", "interstitial"}


CSC_HINT = "Type the card's security code (CVV) yourself — InkVault never stores it."


def _title_segment_naming(fs, known_titles):
    """The page / window title segment that contains a vault title in full ("Harbourline Bank" for the
    entry "Harbourline"), or None. Whole-title containment only: a bare "Mail" segment names nothing."""
    import re
    for title in (fs.page_title, fs.window_title):
        for seg in re.split(r"\s+[\u00b7|\u2014\u2013-]\s+|\s*[|\u00b7]\s*", title or ""):
            v = phishing.slug(seg)
            if len(v) < 3 or len(seg) > 40:
                continue
            for t in known_titles:
                ts = phishing.slug(t)
                if len(ts) >= 4 and ts in v:
                    return seg.strip()
    return None


def build_plan(fs, llm=None, known_titles=(), vlm=None, part=None):
    """fs: FieldSet. llm: optional planner.llm.Llm (asked only when the rules leave gaps).
    known_titles: vault entry titles (no secrets) for the phishing signals.
    part: a checkout with an address AND a card is two fills with two confirmations -
    None/"main" = everything except the card (or the card when there is nothing else), "card" = the
    card fields only. plan["_next_part"] says whether a card part follows."""
    t0 = time.monotonic()
    if fs.refusal:
        raise PlanningError(fs.refusal)
    if not fs.fields:
        raise PlanningError("no input fields found in the window")
    if any("stale" in w for w in fs.warnings):
        raise PlanningError("the accessibility tree looks stale (page title and window title differ)")
    guesses = rules.classify(fs)
    looks_like = rules.brand_from_title(fs.page_title or fs.window_title, fs.domain)
    if known_titles and not (looks_like and phishing.visual_title(looks_like, known_titles)):
        # seen on the board: "Harbourline Bank - Online Banking" -> the last segment is a section name; a segment
        # that names a vault entry is the brand the device must check against that entry's host.
        looks_like = _title_segment_naming(fs, known_titles) or looks_like
    timing = dict(fs.timing_ms)
    timing["rules"] = int((time.monotonic() - t0) * 1000)

    # The tiny field classifier (fieldclf.py) fills what the rules leave open - before the LLM.
    clf = _classifier()
    if clf is not None:
        from . import fieldclf
        # Measured (eval/fieldclf/train.py --eval-only): letting a sure classifier (p >= 0.85) correct
        # weak one-word rule guesses scores 79.3 % vs 79.85 % without it - so it only fills gaps.
        for f, g in zip(fs.fields, guesses):
            if g.type is None:
                t, p = clf.predict(f)
                need = fieldclf.MIN_PROB
                # never a code field from the classifier: one-time codes only by explicit rules
                if p >= need and t not in ("other", "totp") and t != g.type and llm_type_allowed(f, t, fs):
                    g.type, g.confidence, g.why = t, round(min(p, 0.8), 2), "field classifier %.2f" % p
            elif g.type == "birth_date" and g.why == "date input" and fieldclf.veto_date_guess(g, *clf.predict(f)):
                # "date input" alone is a weak birth_date guess; an expiry / renewal / delivery date
                # the classifier is sure about is left alone (typing LESS is always the safe side).
                g.type, g.confidence, g.why = "other", 0.6, "date that is not a birth date (classifier)"
    # Pages that want the owner, not the device (trust / consent / CAPTCHA / security question /
    # SMS code / push / account picker ...): no plan, also for a single hotkey fill.
    from . import steps
    skind, swhy = steps.step_kind(fs, guesses)
    if skind in NO_PLAN_KINDS:
        raise PlanningError(steps.message(skind, fs.domain or fs.app_name, swhy))
    unresolved = [f.id for f, g in zip(fs.fields, guesses) if g.type is None]
    kind = rules.page_kind([g.type for g in guesses])
    used_llm = False
    if llm is not None and (unresolved or kind == "unknown"):
        t1 = time.monotonic()
        answer = llm.classify(fs, guesses, looks_like, ask=unresolved or None)
        timing["llm"] = int((time.monotonic() - t1) * 1000)
        if answer:
            used_llm = True
            for f, g in zip(fs.fields, guesses):
                t = answer.get("fields", {}).get(f.id)
                if g.type is None and t and llm_type_allowed(f, t, fs):
                    g.type, g.confidence, g.why = t, 0.7, "llm"
            # The brand comes from the title first: page text must not be able to talk the
            # model into a different brand and dodge the device's look-alike check.
            looks_like = looks_like or answer.get("looks_like")
            kind = rules.page_kind([g.type for g in guesses])
            if kind == "unknown" and answer.get("page_kind"):
                kind = answer["page_kind"]

    visual = None
    if vlm is not None and fs.app_kind == "browser" and kind in VISUAL_KINDS:
        t1 = time.monotonic()
        visual = vlm.brand()
        timing["vlm"] = int((time.monotonic() - t1) * 1000)
        # If the picture shows a vault entry's brand that the text does not name, send that brand:
        # the device's look-alike check then compares it with the entry's domain (more careful).
        vt = phishing.visual_title(visual, known_titles) if visual else None
        if vt and (not looks_like or not phishing.visual_title(looks_like, known_titles)):
            looks_like = vt
        elif visual and not looks_like:
            looks_like = visual
    # A vault entry's brand named in the page's own headings / text (e.g. a bank's form shown inside
    # another site) beats a title brand that does not fit the domain: the device then compares it with
    # the entry's domain (look-alike block).
    if known_titles and fs.domain:
        lab = phishing.slug(phishing.site_label(fs.domain))
        named = None
        for t in list(fs.headings[:4]) + list(fs.texts[:12]):
            vt = phishing.visual_title(t, known_titles) or next(
                (k for k in known_titles if phishing.slug(k) and phishing.slug(k) in phishing.slug(t)), None)
            if vt:
                named = vt
                break
        # Sent also when the host label spells the title (orbelle-account.localhost names "orbelle Account"): a
        # look-alike may pick exactly that label. Harmless on the real site - the device blocks only when it has
        # no entry for this host and the named entry belongs to another site (link/policy.py).
        if named and (not looks_like or phishing.slug(looks_like) == lab
                      or not phishing.visual_title(looks_like, known_titles)):
            looks_like = named
    risk, reasons = phishing.assess(fs, looks_like, known_titles, visual=visual)

    card_ids = {f.id for f, g in zip(fs.fields, guesses) if g.type in rules.CARD_TYPES}
    rest_ids = {f.id for f, g in zip(fs.fields, guesses) if g.type not in (None, "other", "cc_csc")} - card_ids
    want_card = part == "card" or (card_ids and not rest_ids)
    csc = [f.best_label() or f.id for f, g in zip(fs.fields, guesses) if g.type == "cc_csc"]
    fields = []
    for f, g in zip(fs.fields, guesses):
        if g.type in (None, "other", "cc_csc"):
            continue
        if (f.id in card_ids) != bool(want_card):
            continue
        entry = {"id": f.id, "type": g.type, "after": "none",
                 "locator": {"source": fs.source}}
        label = f.best_label()
        if label:
            entry["label"] = label[:80]
        if f.path:
            entry["locator"]["atspi_path"] = list(f.path)
        if f.bbox:
            entry["locator"]["bbox"] = list(f.bbox)
        fields.append(entry)
    if not fields:
        raise PlanningError("no field the device could fill (found: %s)"
                            % ", ".join(f.best_label() or f.id for f in fs.fields))
    fields = fields[:MAX_FIELDS]
    check_overlap(fs, fields)
    kind = rules.page_kind([f["type"] for f in fields]) if kind == "unknown" or card_ids else kind
    submit = "enter" if kind in SUBMIT_KINDS else "none"   # intent only; no field gets after=enter
    if want_card:
        if not card_origin_ok(fs.url, fs.domain):
            raise NotAllowed("a card is filled only on a secure (https) shop page — %s is not one; "
                             "nothing was typed" % (fs.domain or "this window"))
        kind, submit = "card_form", "none"                 # never Enter / Pay on a card page
        if risk == "medium":
            # A card is bound to no site, so the device cannot compare it with an entry's domain: any
            # look-alike signal (brand + extra words, punycode, a vault brand elsewhere) blocks.
            risk = "high"
            reasons = ["card page: " + r for r in reasons[:1]] + reasons[1:]

    plan = {
        "v": 1,
        "app": {"kind": fs.app_kind, "name": fs.app_name[:64], "window_title": fs.window_title[:200],
                "url": fs.url, "domain": fs.domain},
        "page": {"kind": kind, "looks_like": (looks_like or None) and looks_like[:40],
                 "phishing": {"risk": risk, "reasons": reasons[:4]}},
        "profile": rules.profile_for(fs) if kind == "identity_form" else None,
        "fields": fields,
        "submit": submit,
        "confidence": round(min(g.confidence for g in guesses if g.type not in (None, "other"))
                            if any(g.type not in (None, "other") for g in guesses) else 0.0, 2),
    }
    timing["plan"] = int((time.monotonic() - t0) * 1000)
    plan["timing_ms"] = {k: int(v) for k, v in timing.items()}
    plan["_explain"] = {f.id: g.why for f, g in zip(fs.fields, guesses)}
    plan["_used_llm"] = used_llm
    plan["_next_part"] = "card" if card_ids and not want_card else None
    plan["_csc"] = csc if want_card else []
    plan["_visual"] = visual
    return plan


def public(plan):
    """The plan without the private explanation keys (what goes to the device / the schema)."""
    return {k: v for k, v in plan.items() if not k.startswith("_")}
