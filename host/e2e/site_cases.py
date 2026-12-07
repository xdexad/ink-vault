"""End-to-end cases generated from the demo-site catalog (the demo "fronts").

demo/catalog.py exports CATALOG (one dict per fictional sign-in site of demo/fronts.py; demo/tests check
that it matches the pages) and ADDRESS_FORM. For every site this module builds:

  site_<id>_pages     one hotkey per page (identifier, password, 2FA …), each page checked from outside
  site_<id>_flow      one hotkey for the whole sign-in with the flow grant (one hold)
  site_<id>_blocked   a look-alike host: BLOCKED, nothing typed
  site_<id>_card      a payment page: name / number / expiry typed, security code empty, Pay never pressed
  site_address_form   ADDRESS_FORM: an identity fill, not submitted

Catalog entry (dict):
  id, host, kind ("login" | "card"), entry (vault entry title), start (path, default "/"),
  pages: [{path, fields: {input id/name: field type} or "identity", next, entry (other vault entry),
           click_before (the owner clicks this link/button before the hotkey), next_text, flow (false: not
           part of the one-hotkey sign-in)}],
  done_path, done_text, lookalike_of, trust_prompt {path, click}, skip_reason, spa (steps inside one page),
  flow_expect (the expected one-hotkey outcome when it is not "done": status, typed …; "why" explains it).
Field types are the names cases.json uses (username, email, password, totp, cc_name, cc_number, cc_exp,
cc_exp_month, cc_exp_year …); "empty" = nothing may be typed there (e.g. the security code).

EXPECT_OVERRIDES adds test expectations that are not part of the site description (e.g. a safety stop).
IV_SITE_CATALOG=<file.json> replaces the catalog (e.g. tests/site_catalog_selftest.json).
Cases whose vault entry is missing from the synthetic vault are reported as expected failures (pending).
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
# Test expectations that are not part of the site description, by site id (e.g. a deliberate safety stop:
# {"flow_expect": {"status": "stopped", "typed": {...}, "why": "..."}}). Empty while every front signs in.
EXPECT_OVERRIDES = {}
CARD_SECRETS = ["4111111111111111", "4111 1111 1111 1111", "5555555555554444", "5555 5555 5555 4444"]


def _demo_catalog():
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    try:
        from demo import catalog
    except ImportError:
        return [], None
    return list(getattr(catalog, "CATALOG", []) or []), getattr(catalog, "ADDRESS_FORM", None)


def load_catalog():
    path = os.environ.get("IV_SITE_CATALOG")
    if path:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data["sites"] if isinstance(data, dict) else data
    sites = []
    for site in _demo_catalog()[0]:
        site = dict(site)
        site.update(EXPECT_OVERRIDES.get(site.get("id"), {}))
        sites.append(site)
    return sites


def address_case(form):
    """ADDRESS_FORM: {host, path, entry, next, fields}: an identity fill that is never submitted."""
    return {"id": "site_address_form", "group": "sites", "server": "demo", "site": form["host"],
            "url": "http://%s%s" % (form["host"], form["path"]),
            "steps": [{"status": "done", "entry": form["entry"], "fields": dict(form["fields"]),
                       "submitted": False, "submit_pending": False}]}


def vault_titles(vault_path):
    """{title: entry} of the synthetic vault."""
    with open(vault_path, encoding="utf-8") as f:
        return {e.get("title"): e for e in json.load(f).get("entries", [])}


def _entry_host(e):
    import urllib.parse
    return urllib.parse.urlsplit(e.get("url") or "").hostname


def _missing(case, site, titles):
    """Why the synthetic vault cannot serve this case yet ('' = it can)."""
    if titles is None:
        return ""
    if case.get("flow"):               # a flow picks the entry by the host, not by the title
        ent = next((e for e in titles.values() if _entry_host(e) == site["host"]), None)
        if ent is None:
            return "no vault entry for %s yet" % site["host"]
        need_totp = case["flow"].get("typed", {}).get("totp")
    else:
        wanted = [s.get("entry") for s in case["steps"] if s.get("entry")]
        lost = sorted({t for t in wanted if t not in titles})
        if lost:
            return "vault entry %s not in the synthetic vault yet" % ", ".join(map(repr, lost))
        ent = titles.get(site.get("entry")) or {}
        need_totp = any(t == "totp" for s in case["steps"] if isinstance(s.get("fields"), dict)
                        for t in s["fields"].values())
    if need_totp and not ent.get("totp"):
        return "vault entry %r has no TOTP yet" % ent.get("title")
    return ""


def _url(site, path=None):
    return "http://%s%s" % (site["host"], path if path is not None else site.get("start", "/"))


def _page_step(site, page, last):
    fields = page.get("fields", {})
    step = {"status": "done", "entry": page.get("entry", site.get("entry")),
            "fields": fields if isinstance(fields, str) else dict(fields),
            "submitted": page.get("submitted", True), "submit_pending": False, "user_enter": True}
    if page.get("click_before"):
        step["click_before"] = page["click_before"]
    if site.get("spa"):
        if step["submitted"]:
            step["next_path"] = site.get("start", "/")
        if page.get("next_text"):
            step["next_text"] = page["next_text"]
    else:
        nxt = page.get("next") or (site.get("done_path") if last else None)
        if nxt:
            step["next_path"] = nxt
        if last and site.get("done_text"):
            step["next_text"] = site["done_text"]
    return step


def _typed_counts(pages):
    counts = {}
    for page in pages:
        for ftype in page.get("fields", {}).values():
            if ftype != "empty":
                counts[ftype] = counts.get(ftype, 0) + 1
    return counts


def cases_for(site, titles=None):
    """All generated cases for one catalog entry. titles: vault entry titles (None = do not check)."""
    sid, kind = site["id"], site.get("kind", "login")
    base = {"group": "sites", "server": "demo", "site": sid}
    out = []
    pages = site.get("pages", [])

    if site.get("lookalike_of"):
        fields = {k: "empty" for k in (pages[0].get("fields", {}) if pages else {})}
        out.append(dict(base, id="site_%s_blocked" % sid, url=_url(site),
                        steps=[{"status": "blocked", "fields": fields, "submitted": False}]))
    elif kind == "card":
        page = pages[0] if pages else {"fields": {}}
        out.append(dict(base, id="site_%s_card" % sid, url=_url(site, page.get("path")),
                        steps=[{"status": "done", "entry": site["entry"], "fields": dict(page["fields"]),
                                "submitted": False, "submit_pending": False, "confirmations": 1,
                                "screen_has": [site["host"], page.get("last4", "1111")],
                                "screen_never": CARD_SECRETS}]))
    elif pages:
        steps = [_page_step(site, p, i == len(pages) - 1) for i, p in enumerate(pages)]
        out.append(dict(base, id="site_%s_pages" % sid, url=_url(site, pages[0].get("path")), steps=steps))
        flow_pages = [p for p in pages if p.get("flow", True)]
        if flow_pages:
            flow = {"status": "done", "typed": _typed_counts(flow_pages), "confirmations": 1}
            if site.get("done_path") or site.get("spa"):
                flow["final_path"] = site.get("done_path") or site.get("start", "/")
            if site.get("done_text"):
                flow["final_text"] = site["done_text"]
            if site.get("flow_expect"):        # a deliberate stop (e.g. a safety rule): check that instead
                flow = {k: v for k, v in site["flow_expect"].items() if k != "why"}
                flow.setdefault("confirmations", 1)
            tp = site.get("trust_prompt")
            if tp:
                flow["user"] = {tp["path"]: {"click": tp["click"]}}
            out.append(dict(base, id="site_%s_flow" % sid, url=_url(site, pages[0].get("path")), steps=[],
                            flow=flow, board_flow=True))

    for c in out:
        if site.get("skip_reason"):
            c["backends"] = ["board"]
            c["skip_reason"] = site["skip_reason"]
        why = site.get("pending") or _missing(c, site, titles)
        if why:
            c["pending_reason"] = why
    return out


def generated_cases(vault_path=None):
    titles = vault_titles(vault_path) if vault_path and os.path.exists(vault_path) else None
    cases = []
    for site in load_catalog():
        try:
            cases.extend(cases_for(site, titles))
        except (KeyError, TypeError, IndexError, AttributeError) as e:   # an entry this generator does not understand
            cases.append({"id": "site_%s_catalog" % site.get("id", "?"), "group": "sites", "url": "", "steps": [],
                          "catalog_error": "catalog entry not understood: %r" % (e,)})
    form = None if os.environ.get("IV_SITE_CATALOG") else _demo_catalog()[1]
    if form:
        c = address_case(form)
        if titles is not None and form["entry"] not in titles:
            c["pending_reason"] = "vault entry %r not in the synthetic vault yet" % form["entry"]
        cases.append(c)
    return cases
