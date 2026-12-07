"""Device fill policy, the same rules the firmware applies (app/link/fill_policy.c, link_fill.c).

An entry fills only on the exact host of its URL (or an explicit "*.base" wildcard);
the registrable-domain rule only decides whether a refusal is a look-alike BLOCK.

Used by MockDevice and by the host tests
that pin down the matching rules; the device is the authority, this is a mirror.
"""
from dataclasses import dataclass, field
from typing import List, Optional

from . import wire

# two-label public suffixes: the registrable domain then has three labels
PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
    "com.br", "gov.sk", "gov.cz", "co.at", "or.at",
})


def _ascii_lower(s):
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)


def host_of_url(url):
    """Host part of a URL, ASCII lower case; 'app:<id>' as is. Mirrors fill_host_of_url() in C
    step by step: trim spaces/tabs, scheme only before the first / ? #, user info, port."""
    u = url or ""
    b, n = 0, len(u)
    while b < n and u[b] in " \t":
        b += 1
    while n > b and u[n - 1] in " \t":
        n -= 1
    u = u[b:n]
    if _ascii_lower(u[:4]) == "app:":
        return _ascii_lower(u)
    b = 0
    for i in range(len(u) - 2):
        if u[i:i + 3] == "://":
            b = i + 3
            break
        if u[i] in "/?#":
            break
    e = b
    while e < len(u) and u[e] not in "/?#":
        e += 1
    for i in range(e, b, -1):
        if u[i - 1] == "@":
            b = i
            break
    if b < e and u[b] == "[":
        b += 1
        c = b
        while c < e and u[c] != "]":
            c += 1
        e = c
    else:
        for i in range(b, e):
            if u[i] == ":":
                e = i
                break
    while e > b and u[e - 1] == ".":
        e -= 1
    return _ascii_lower(u[b:e])


def registrable(host):
    """Last two labels (three under a known two-label public suffix); app:<id> as is."""
    h = (host or "").lower().rstrip(".")
    if h.startswith("app:"):
        return h
    labels = h.split(".")
    if len(labels) <= 2 or all(c in "0123456789." for c in h):
        return h
    if ".".join(labels[-2:]) in PUBLIC_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def same_site(a, b):
    """Same registrable domain: only for the look-alike warning, never to allow."""
    ra, rb = registrable(a), registrable(b)
    return bool(ra) and ra == rb


def host_match(entry_host, domain):
    """An entry may fill on domain: exact host, or its explicit '*.base' wildcard."""
    if not entry_host or not domain:
        return False
    if entry_host.startswith("*.") and len(entry_host) > 2:
        base = entry_host[2:]
        return domain == base or domain.endswith("." + base)
    return entry_host == domain


def lookalike(looks, title):
    """Both >= 3 bytes (UTF-8, spaces trimmed) and one contains the other, ASCII case-insensitive.
    Mirrors fill_lookalike() in C byte for byte."""
    a = (looks or "").encode("utf-8").strip(b" ").lower()
    b = (title or "").encode("utf-8").strip(b" ").lower()
    return len(a) >= 3 and len(b) >= 3 and (a in b or b in a)


@dataclass
class Decision:
    action: str                    # "ask", "block" (reason 2), "refuse" (reason 3)
    reason: int = 0
    candidates: List[str] = field(default_factory=list)     # titles only, never values
    looks_like_title: Optional[str] = None
    _entries: List[dict] = field(default_factory=list, repr=False)   # for the mock only


def entry_domain(entry):
    return host_of_url(entry.get("url", ""))


def _password_entries(vault):
    return [e for e in vault if e.get("type") == "password"]


def _has_totp(entry, vault, site):
    if entry.get("totp"):
        return True
    return any(e.get("type") == "totp" and host_match(entry_domain(e), site) for e in vault)


def decide(req, vault):
    """req: dict from wire.plan_to_request; vault: list of entry dicts (demo_vault.json format)."""
    kind, types, site = req["kind"], set(req["types"]) - {0}, req["domain"]
    looks = req.get("looks_like") or ""

    if kind == wire.KINDS["card_form"]:                   # any shop, asked every time
        cards = [e for e in vault if e.get("type") == "card"]
        if req["risk"] == 2:
            return Decision("block", wire.REASON_PHISHING)
        if not [e for e in _password_entries(vault) if host_match(entry_domain(e), site)]:
            for e in vault:
                dom = entry_domain(e)
                if dom and not same_site(dom, site) and lookalike(looks, e.get("title")):
                    return Decision("block", wire.REASON_PHISHING, looks_like_title=e.get("title"))
        if not cards:
            return Decision("refuse", wire.REASON_NO_ENTRY)
        return Decision("ask", candidates=[e.get("title", "") for e in cards], _entries=cards)

    if kind == wire.KINDS["identity_form"]:
        profiles = [e for e in vault if e.get("type") == "identity"]
        want = {1: "personal", 2: "work"}.get(req["profile"])
        if want:
            profiles = [e for e in profiles if e.get("profile") == want]
        if req["risk"] == 2:
            return Decision("block", wire.REASON_PHISHING)
        if not profiles:
            return Decision("refuse", wire.REASON_NO_ENTRY)
        return Decision("ask", candidates=[e.get("title", "") for e in profiles], _entries=profiles)

    cands = [e for e in _password_entries(vault) if host_match(entry_domain(e), site)]
    if wire.FIELD_TYPES["totp"] in types:
        cands = [e for e in cands if _has_totp(e, vault, site)]
        if kind == wire.KINDS["totp"] and not cands:      # a TOTP-only entry for the site
            cands = [e for e in vault if e.get("type") == "totp" and host_match(entry_domain(e), site)]

    if req["risk"] == 2:
        return Decision("block", wire.REASON_PHISHING)
    if not cands:
        for e in vault:
            dom = entry_domain(e)
            if not dom or same_site(dom, site):
                continue
            if lookalike(looks, e.get("title")):
                return Decision("block", wire.REASON_PHISHING, looks_like_title=e.get("title"))
    if not cands:
        return Decision("refuse", wire.REASON_NO_ENTRY)
    return Decision("ask", candidates=[e.get("title", "") for e in cands], _entries=cands)


def field_source(ftype, entry):
    """Name of the entry field a wire type is typed from (for the mock's messages)."""
    name = wire.FIELD_NAMES.get(ftype, "?")
    if entry.get("type") == "identity":
        if name == "full_name" and not entry.get("full_name"):
            return "given_name + family_name"
        return name
    return {"username": "user", "email": "user", "password": "password",
            "current_password": "password", "new_password": "device-generated password",
            "totp": "current 2FA code"}.get(name, name)


def field_value_present(ftype, entry):
    """Whether the device would have something to type (never returns the value)."""
    name = wire.FIELD_NAMES.get(ftype)
    if entry.get("type") == "card":
        return bool(entry.get("holder") if name == "cc_name" else entry.get("number") if name == "cc_number"
                    else entry.get("expiry"))
    if entry.get("type") == "identity":
        if name == "full_name":
            return bool(entry.get("full_name") or entry.get("given_name") or entry.get("family_name"))
        return bool(entry.get(name))
    if name in ("username", "email"):
        return bool(entry.get("user"))
    if name in ("password", "current_password"):
        return bool(entry.get("password"))
    if name == "totp":
        return bool(entry.get("totp")) or entry.get("type") == "totp"
    return name == "new_password"
