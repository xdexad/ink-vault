"""Intent commands: "log me into DevHub" -> open the site, wait for it, fill, go on to 2FA.

    python -m inkvault_agent do "log me into DevHub" [--mock]
    run_intent(device, "log me into DevHub", options={...}) -> IntentResult   (for the app daemon)

Safety rules:
- The URL that is opened comes ONLY from the device's own entry (public URL field, read with GET),
  never from the command text, the LLM or a page. The command only picks one of the entry titles.
- Every fill is a normal fill: the device checks the domain binding and asks the owner.
- After the site is open the multi-step flow engine (flow.py) takes over: budgets, step kinds, no
  retries, never clicks; every fill is still confirmed by the device.
"""
import difflib
import os
import re
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import List, Optional

from . import fill as fillmod
from .perceive import PerceptionError, perceive
from .urls import domain_of

PAGE_TIMEOUT_S = 15.0
BROWSER_DEFAULT = "firefox"

VERBS = [
    (re.compile(r"^(?:please\s+)?(?:log|sign)\s*(?:me\s+)?(?:in(?:to)?|on(?:to)?|on to)\s+(?:to\s+)?(?:my\s+)?(.+)$"), "login"),
    (re.compile(r"^(?:please\s+)?(?:open|go to|take me to)\s+(?:my\s+)?(.+)$"), "login"),
    (re.compile(r"^(?:please\s+)?(?:fill(?: in)?|enter|type)\s+(?:my\s+)?(.+?)(?:\s+here)?$"), "fill_here"),
]
FILLER = re.compile(r"\b(account|website|site|page|please|now|for me)\b")


@dataclass
class IntentResult:
    status: str                       # done | unknown_site | no_url | not_understood | error | + fill statuses
    message: str
    site: Optional[str] = None        # entry title chosen
    url: Optional[str] = None
    steps: List[object] = field(default_factory=list)   # FillResult per page

    @property
    def ok(self):
        return self.status == "done"


def parse(text):
    """-> (action, target) with action in login | fill_here, or (None, None)."""
    t = re.sub(r"\s+", " ", (text or "").strip().lower()).rstrip(".!?")
    for rx, action in VERBS:
        m = rx.match(t)
        if m:
            target = FILLER.sub(" ", m.group(1))
            return action, re.sub(r"\s+", " ", target).strip(" .")
    return None, None


def _slug(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def match_title(target, titles, llm=None):
    """Pick one of the entry titles for the target words. Rules first (exact, contains, close
    spelling); the LLM only chooses among the given titles (enum) and may say none."""
    ts = _slug(target)
    if not ts or not titles:
        return None
    for t in titles:
        if _slug(t) == ts:
            return t
    hits = [t for t in titles if ts in _slug(t) or (_slug(t) and _slug(t) in ts)]
    if len(hits) == 1:
        return hits[0]
    close = difflib.get_close_matches(ts, [_slug(t) for t in titles], n=2, cutoff=0.75)
    if len(close) == 1:
        return next(t for t in titles if _slug(t) == close[0])
    if llm is not None and hasattr(llm, "choose"):
        pick = llm.choose(target, list(titles))
        if pick in titles:
            return pick
    return None


def password_sites(device):
    """[(title, url)] of password entries with a web URL. Uses the device's GET (public fields:
    title, user, url); never values."""
    if not hasattr(device, "get"):
        raise RuntimeError("the link library cannot read entry URLs yet (needs Device.get)")
    out = []
    for eid, etype, flags, title in device.entries():
        if etype != 1:                         # password entries only
            continue
        info = device.get(eid) or {}
        url = info.get("url") or ""
        if domain_of(url):
            out.append((title, url))
    return out


def open_url(url, browser=None):
    """Open a vault URL in the browser (only http/https, never anything else)."""
    if not domain_of(url):
        raise ValueError("not a web URL")
    cmd = shlex.split(browser or os.environ.get("INKVAULT_BROWSER") or BROWSER_DEFAULT)
    subprocess.Popen(cmd + [url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     stdin=subprocess.DEVNULL, start_new_session=True)


def wait_for_page(domain, app=None, timeout=PAGE_TIMEOUT_S, need_fields=True, poll=0.4, not_url=None):
    """Poll AT-SPI until the active browser shows a page on `domain` (with input fields);
    with not_url: a page other than that one (the next step after a submit)."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            fs = perceive(source="atspi", app_filter=app)
            last = fs.domain
            if fs.domain == domain and (fs.fields or not need_fields) and (not not_url or fs.url != not_url):
                return fs
        except PerceptionError as e:
            last = str(e)
        time.sleep(poll)
    raise PerceptionError("the page on %s did not appear (last seen: %s)" % (domain, last))


def run_intent(device, text, *, options=None):
    """Plan and run the steps of a command. options: as run_fill, plus browser (command line to
    open a URL), app (window filter while waiting), titles (cached entry titles, optional)."""
    options = dict(options or {})
    out = options.get("out") or (lambda s: None)
    action, target = parse(text)
    if action is None:
        return IntentResult("not_understood", "I did not understand %r. Try: log me into <site>." % text[:60])
    if action == "fill_here":
        res = fillmod.run_fill(device, options=options)
        return IntentResult(res.status, res.message, steps=[res])

    try:
        sites = password_sites(device)
    except RuntimeError as e:
        return IntentResult("error", "Cannot list the sites: %s." % e)
    except Exception as e:                       # noqa: BLE001 - device refused the list etc.
        return IntentResult("error", "The device did not give the list of sites (%s)." % e)
    titles = [t for t, _ in sites]
    llm = fillmod._llm_from_options(options)
    title = match_title(target, titles, llm=llm)
    if title is None:
        return IntentResult("unknown_site", "No entry on the device matches %r. Known: %s."
                            % (target, ", ".join(titles) or "none"))
    url = dict(sites)[title]
    domain = domain_of(url)
    out("site: %s -> %s" % (title, url))
    try:
        open_url(url, options.get("browser"))
        wait_for_page(domain, options.get("app"))
    except (OSError, ValueError, PerceptionError) as e:
        return IntentResult("error", "Could not open %s: %s." % (title, e), title, url)

    from .flow import run_flow
    fs = None
    try:
        fs = wait_for_page(domain, options.get("app"), timeout=1.0)
    except PerceptionError:
        pass
    res = run_flow(device, options=options, fieldset=fs)
    return IntentResult("done" if res.ok else res.status, "%s: %s" % (title, res.message), title, url, res.steps)

