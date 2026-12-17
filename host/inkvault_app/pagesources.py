"""More gauges for the status page (hostpage.py), all computed on this computer: CI, calendar, mail, a command.

Each source is optional: it is used only when its name is listed in the setting "page_gauges", and it is
configured with its own setting (settings.py). Slow work (a command, the network) runs in a background thread
at most once per poll interval; the page thread only reads the last result (it waits up to FIRST_WAIT_S once,
for the very first one), so a hanging server or command never holds the page back.

    ci    latest GitHub Actions run of "page_ci_repo" ("owner/name") through the `gh` command-line tool, with
          the login `gh` already has (the app stores no token). Every 2 min.
          text: ok (bar full) | FAIL (bar empty) | cancel | skip | queued | run 3m (bar fills over 10 min, at
          most 90 %)
    next  the next event of the next 24 hours from "page_ics": an iCalendar file or an https:// (webcal://)
          address. Fetched every 10 min. The gauge's label is the start ("14:30", "tm 09:00" for tomorrow,
          "now" for an event that began less than 5 min ago, "tomorrow" for an all-day event), its text the
          title; the bar fills during the last 60 min before the start. No event: "next  none".
    mail  unread mail from "page_mail": a Maildir path (files in new/, and files in cur/ without the seen
          flag), every 30 s; or "imaps://user@host[:port][/mailbox]" (UNSEEN in INBOX by default), every
          2 min, with the password taken only from ~/.netrc (machine <host> login <user> password <...>);
          the app never stores it. text: "3 new"; the bar is full at MAIL_CAP.
    cmd   the output of the command "page_cmd" (run without a shell, 10 s at most, every 30 s): JSON
          {"label": "build", "pct": 40, "text": "3/8"} or a list of such objects, or lines "label pct text"
          (pct "-" = no bar). As many gauges as the other gauges leave free.

Errors: a source never stops the page. A source that is not set up shows "unset"; one that fails shows a
short reason instead of a value ("no gh", "gh auth", "net err", "timeout", "no file", "no pass", "exit 2",
"bad out", or "err"), without a bar. A good value stays on the page for a while when a later poll fails
(KEEP_S), so a short outage does not flicker. Labels and texts are cut to 8 printable ASCII characters
(the protocol's limit).

The calendar parser reads VEVENT DTSTART / DTEND / DURATION / SUMMARY / STATUS / UID / RECURRENCE-ID / EXDATE
and RRULE with FREQ=DAILY or WEEKLY, INTERVAL, COUNT, UNTIL, BYDAY and WKST; lines are unfolded. Times in UTC
("Z") and with a TZID are converted with zoneinfo (also a few common Windows zone names); floating times,
unknown zones and all-day dates are this computer's local time. An event with a rule it cannot expand
(another FREQ, or BYMONTH, BYSETPOS ...) counts with its first start only.
"""
import imaplib
import json
import netrc
import os
import re
import shlex
import shutil
import ssl
import subprocess
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone
from urllib.parse import unquote, urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MAX_GAUGES = 6
CUT = 8                        # label and text length on the device
FIRST_WAIT_S = 0.5             # the page waits this long for a source's very first result
EVERY_S = {"ci": 120, "next": 600, "maildir": 30, "imap": 120, "cmd": 30}
KEEP_S = {"ci": 600, "next": 3600, "maildir": 0, "imap": 600, "cmd": 0}
TIMEOUT_S = {"ci": 20, "next": 20, "imap": 20, "cmd": 10}
MAIL_CAP = 10                  # unread mails for a full bar
MAX_ICS = 4 << 20              # bytes of calendar data read at most
MAX_OUT = 16384                # bytes of command output read at most
NOW_GRACE_S = 300              # an event that began this long ago is still "now"
WINDOW_S = 86400               # only events of the next 24 hours
RUN_FULL_S = 600               # a running CI job's bar fills over this time
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
WEEKDAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")
WINDOWS_ZONES = {
    "UTC": "UTC", "GMT Standard Time": "Europe/London", "W. Europe Standard Time": "Europe/Berlin",
    "Romance Standard Time": "Europe/Paris", "Central Europe Standard Time": "Europe/Budapest",
    "Central European Standard Time": "Europe/Warsaw", "E. Europe Standard Time": "Europe/Chisinau",
    "FLE Standard Time": "Europe/Kiev", "GTB Standard Time": "Europe/Bucharest",
    "Russian Standard Time": "Europe/Moscow", "Eastern Standard Time": "America/New_York",
    "Central Standard Time": "America/Chicago", "Mountain Standard Time": "America/Denver",
    "Pacific Standard Time": "America/Los_Angeles", "China Standard Time": "Asia/Shanghai",
    "Tokyo Standard Time": "Asia/Tokyo", "India Standard Time": "Asia/Kolkata",
    "AUS Eastern Standard Time": "Australia/Sydney",
}


class SourceError(Exception):
    """A source failed; .text is what the gauge shows (at most 8 characters)."""

    def __init__(self, text):
        super().__init__(text)
        self.text = clean(text) or "err"


def clean(s, n=CUT):
    """Printable ASCII, single spaces, at most n characters (accents dropped, other characters left out)."""
    s = unicodedata.normalize("NFKD", str(s if s is not None else ""))
    s = "".join(ch for ch in s if 0x20 <= ord(ch) <= 0x7E or ch in "\t\n\r")
    return " ".join(s.split())[:n].rstrip()


def _pct(v):
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, str):
        v = v.strip().rstrip("%")
        if v in ("", "-") or v.lower() in ("none", "null"):
            return None
    try:
        v = float(v)
    except (TypeError, ValueError):
        raise ValueError("pct")
    if v != v:                                    # NaN
        return None
    return max(0, min(100, int(round(v))))


# -- polling --------------------------------------------------------------------------------------------------

class Poll:
    """fn() at most every every_s, in a background thread (inline with sync=True); get() never waits long.

    get() -> None (no result yet) | ("ok", value) | ("err", text). After a failure the last good value is
    returned while it is younger than keep_s."""

    def __init__(self, key, fn, every_s, keep_s=0, sync=False, clock=time.monotonic):
        self.key, self.fn, self.every_s, self.keep_s, self.sync, self.clock = key, fn, every_s, keep_s, sync, clock
        self.result = None
        self._good, self._good_at = None, None
        self._at = None
        self._busy = False
        self._done = threading.Event()
        self._mu = threading.Lock()

    def get(self, wait_s=FIRST_WAIT_S):
        with self._mu:
            due = not self._busy and (self._at is None or self.clock() - self._at >= self.every_s)
            if due:
                self._busy, self._at = True, self.clock()
        if due:
            if self.sync:
                self._work()
            else:
                threading.Thread(target=self._work, name="page-source", daemon=True).start()
        if self.result is None and not self.sync and wait_s:
            self._done.wait(wait_s)
        with self._mu:
            r = self.result
            if r and r[0] == "err" and self._good is not None and self.clock() - self._good_at < self.keep_s:
                return self._good
            return r

    def _work(self):
        try:
            r = ("ok", self.fn())
        except SourceError as e:
            r = ("err", e.text)
        except Exception:
            r = ("err", "err")
        with self._mu:
            self.result, self._busy = r, False
            if r[0] == "ok":
                self._good, self._good_at = r, self.clock()
        self._done.set()


# -- ci: GitHub Actions through gh ----------------------------------------------------------------------------

def fetch_ci(repo, run=subprocess.run, which=shutil.which, timeout=TIMEOUT_S["ci"]):
    """The latest run of repo as gh reports it (dict), or None when there is none."""
    gh = which("gh")
    if not gh:
        raise SourceError("no gh")
    env = dict(os.environ, GH_PROMPT_DISABLED="1", NO_COLOR="1", GH_NO_UPDATE_NOTIFIER="1")
    try:
        r = run([gh, "run", "list", "--repo", repo, "--limit", "1", "--json",
                 "status,conclusion,name,createdAt"],    # "name": older gh has no workflowName
                capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL, env=env)
    except subprocess.TimeoutExpired:
        raise SourceError("timeout")
    except OSError:
        raise SourceError("no gh")
    if r.returncode != 0:
        err = (r.stderr or "").lower()
        raise SourceError("gh auth" if ("auth login" in err or "not logged" in err or "authentication" in err)
                          else "gh err")
    try:
        runs = json.loads(r.stdout or "[]")
    except ValueError:
        raise SourceError("gh err")
    if not isinstance(runs, list):
        raise SourceError("gh err")
    return runs[0] if runs and isinstance(runs[0], dict) else None


def _iso_ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def ci_gauge(run, now=None):
    now = time.time() if now is None else now
    if run is None:
        return ("ci", None, "no runs")
    status = str(run.get("status") or "").lower()
    concl = str(run.get("conclusion") or "").lower()
    if status == "completed":
        if concl == "success":
            return ("ci", 100, "ok")
        if concl in ("failure", "timed_out", "startup_failure"):
            return ("ci", 0, "FAIL")
        if concl == "cancelled":
            return ("ci", 0, "cancel")
        if concl in ("skipped", "neutral"):
            return ("ci", None, "skip")
        return ("ci", None, clean(concl) or "done")
    if status in ("queued", "waiting", "pending", "requested"):
        return ("ci", 0, "queued")
    t0 = _iso_ts(run.get("createdAt"))
    s = max(0, now - t0) if t0 else 0
    m = int(s // 60)
    text = "run %dm" % m if m < 100 else "run %dh" % min(99, m // 60)
    return ("ci", max(5, min(90, int(round(100 * s / RUN_FULL_S)))), text)


# -- next: iCalendar ------------------------------------------------------------------------------------------

def unfold(text):
    """Content lines with folding removed (a line starting with a space or tab continues the previous one)."""
    out = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw[:1] in (" ", "\t") and out:
            out[-1] += raw[1:]
        elif raw:
            out.append(raw)
    return out


def _split_quoted(s, sep):
    parts, cur, q = [], [], False
    for ch in s:
        if ch == '"':
            q = not q
        if ch == sep and not q:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def content_line(line):
    """'NAME;P=v:value' -> (NAME, {P: v}, value) or None."""
    q = False
    for i, ch in enumerate(line):
        if ch == '"':
            q = not q
        elif ch == ":" and not q:
            head, value = line[:i], line[i + 1:]
            break
    else:
        return None
    parts = _split_quoted(head, ";")
    params = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        params[k.strip().upper()] = v.strip().strip('"')
    return parts[0].strip().upper(), params, value


def unescape(s):
    out, i = [], 0
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            n = s[i + 1]
            out.append(" " if n in "nN" else n)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def zone(tzid):
    if not tzid:
        return None
    name = tzid.strip().strip('"').lstrip("/")
    for n in (name, WINDOWS_ZONES.get(name)):
        if n:
            try:
                return ZoneInfo(n)
            except (ZoneInfoNotFoundError, ValueError, OSError):
                pass
    return None


DT_RE = re.compile(r"^(\d{8})T(\d{6})(Z?)$")


def parse_dt(value, params=None):
    """A DATE (datetime.date), a UTC or zoned datetime (aware), or a floating datetime (naive)."""
    v = value.strip()
    params = params or {}
    if params.get("VALUE", "").upper() == "DATE" or (len(v) == 8 and v.isdigit()):
        return date(int(v[:4]), int(v[4:6]), int(v[6:8]))
    m = DT_RE.match(v)
    if not m:
        raise ValueError("date-time")
    naive = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
    if m.group(3):
        return naive.replace(tzinfo=timezone.utc)
    z = zone(params.get("TZID"))
    return naive.replace(tzinfo=z) if z else naive


DUR_RE = re.compile(r"^([+-]?)P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$")


def parse_duration(v):
    m = DUR_RE.match(v.strip().upper())
    if not m:
        raise ValueError("duration")
    w, d, h, mi, s = (int(x or 0) for x in m.groups()[1:])
    td = timedelta(weeks=w, days=d, hours=h, minutes=mi, seconds=s)
    return -td if m.group(1) == "-" else td


def ts(d, local=None):
    """Unix seconds of a date (local midnight), a floating datetime (local) or an aware datetime."""
    if not isinstance(d, datetime):
        d = datetime(d.year, d.month, d.day)
    if d.tzinfo is None:
        return d.replace(tzinfo=local).timestamp() if local else d.timestamp()
    return d.timestamp()


class Event:
    __slots__ = ("start", "end", "all_day", "title", "uid", "rrule", "exdates", "recurrence_id", "cancelled")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))


def _parse_rrule(v):
    out = {}
    for part in v.split(";"):
        k, _, val = part.partition("=")
        if k:
            out[k.strip().upper()] = val.strip().upper()
    return out


def _event(props):
    def first(name):
        v = props.get(name)
        return v[0] if v else (None, None)
    params, value = first("DTSTART")
    if value is None:
        return None
    try:
        start = parse_dt(value, params)
    except ValueError:
        return None
    all_day = not isinstance(start, datetime)
    end = None
    p, v = first("DTEND")
    if v is not None:
        try:
            end = parse_dt(v, p)
        except ValueError:
            end = None
    if end is None:
        _p, v = first("DURATION")
        try:
            end = start + parse_duration(v) if v else None
        except ValueError:
            end = None
    if end is None:
        end = start + timedelta(days=1) if all_day else start
    _p, summary = first("SUMMARY")
    _p, status = first("STATUS")
    _p, uid = first("UID")
    _p, rrule = first("RRULE")
    rid = None
    p, v = first("RECURRENCE-ID")
    if v is not None:
        try:
            rid = parse_dt(v, p)
        except ValueError:
            rid = None
    exdates = []
    for p, v in props.get("EXDATE", ()):
        for one in v.split(","):
            try:
                exdates.append(parse_dt(one, p))
            except ValueError:
                pass
    return Event(start=start, end=end, all_day=all_day, title=unescape(summary or "").strip(),
                 uid=(uid or "").strip() or None, rrule=_parse_rrule(rrule) if rrule else None,
                 exdates=exdates, recurrence_id=rid, cancelled=(status or "").strip().upper() == "CANCELLED")


def parse_ics(text):
    """[Event] from iCalendar text; anything it does not understand is skipped."""
    events, cur, depth = [], None, 0
    for line in unfold(text):
        cl = content_line(line)
        if not cl:
            continue
        name, params, value = cl
        if name == "BEGIN":
            if cur is None:
                if value.strip().upper() == "VEVENT":
                    cur, depth = {}, 0
            else:
                depth += 1                       # VALARM and the like inside an event
            continue
        if name == "END":
            if cur is not None:
                if depth:
                    depth -= 1
                elif value.strip().upper() == "VEVENT":
                    ev = _event(cur)
                    if ev:
                        events.append(ev)
                    cur = None
            continue
        if cur is not None and depth == 0:
            cur.setdefault(name, []).append((params, value))
    return events


MAX_STEPS = 50000


def _same_kind(d, like):
    """d converted to the kind of like (date / naive / aware), for comparisons with the event's own starts."""
    if not isinstance(like, datetime):
        return d if not isinstance(d, datetime) else d.date()
    if not isinstance(d, datetime):
        return datetime(d.year, d.month, d.day, tzinfo=like.tzinfo)
    return d


def _expand(ev, lo, hi, local=None, skip=frozenset()):
    """Starts (date / datetime) of ev's occurrences whose start lies in [lo, hi] (unix seconds)."""
    start = ev.start
    rule = ev.rrule
    excluded = set(skip)
    for x in ev.exdates or ():
        excluded.add(ts(_same_kind(x, start), local))

    def single():
        t = ts(start, local)
        return [start] if lo <= t <= hi and t not in excluded else []
    if not rule:
        return single()
    freq = rule.get("FREQ")
    known = {"FREQ", "INTERVAL", "COUNT", "UNTIL", "BYDAY", "WKST"}
    try:
        interval = max(1, int(rule.get("INTERVAL", "1")))
        count = int(rule["COUNT"]) if "COUNT" in rule else None
        until = parse_dt(rule["UNTIL"]) if "UNTIL" in rule else None
        byday = None
        if "BYDAY" in rule:
            byday = set()
            for d in rule["BYDAY"].split(","):
                if d not in WEEKDAYS:
                    raise ValueError("BYDAY with a position")
                byday.add(WEEKDAYS.index(d))
        wkst = WEEKDAYS.index(rule.get("WKST", "MO"))
    except (ValueError, KeyError):
        return single()
    if freq not in ("DAILY", "WEEKLY") or set(rule) - known:
        return single()

    def beyond(d):
        if until is None:
            return False
        if not isinstance(until, datetime):
            return (d.date() if isinstance(d, datetime) else d) > until
        return ts(d, local) > ts(until, local)

    t0 = ts(start, local)
    out, n = [], 0
    if freq == "DAILY":
        step = interval
        k = 0 if count is not None else max(0, int((lo - t0) // (step * 86400)) - 2)
        d = start + timedelta(days=k * step)
        for _ in range(MAX_STEPS):
            if beyond(d):
                break
            if byday is None or d.weekday() in byday:
                n += 1
                if count is not None and n > count:
                    break
                t = ts(d, local)
                if t > hi:
                    break
                if t >= lo and t not in excluded:
                    out.append(d)
            d = d + timedelta(days=step)
        return out
    offsets = sorted(((wd - wkst) % 7) for wd in (byday or {start.weekday()}))
    week0 = start - timedelta(days=(start.weekday() - wkst) % 7)
    w = 0 if count is not None else max(0, int((lo - t0) // (interval * 7 * 86400)) - 2)
    for _ in range(MAX_STEPS):
        base = week0 + timedelta(weeks=w * interval)
        for off in offsets:
            d = base + timedelta(days=off)
            if d < start:
                continue
            if beyond(d):
                return out
            n += 1
            if count is not None and n > count:
                return out
            t = ts(d, local)
            if t > hi:
                return out
            if t >= lo and t not in excluded:
                out.append(d)
        w += 1
    return out


def occurrences(events, lo, hi, local=None):
    """[(start unix seconds, all_day, title)] of every occurrence starting in [lo, hi], sorted."""
    moved = {}                                   # uid -> starts replaced by a RECURRENCE-ID event
    for ev in events:
        if ev.recurrence_id is not None and ev.uid:
            moved.setdefault(ev.uid, set()).add(ts(ev.recurrence_id, local))
    out = []
    for ev in events:
        if ev.cancelled:
            continue
        skip = moved.get(ev.uid, ()) if ev.recurrence_id is None else ()
        for d in _expand(ev, lo, hi, local, skip):
            out.append((ts(d, local), ev.all_day, ev.title))
    out.sort(key=lambda o: (o[0], o[1]))
    return out


def read_ics(src, timeout=TIMEOUT_S["next"], opener=None):
    """The text of a local .ics file or an https:// (webcal://) calendar."""
    src = src.strip()
    if src.lower().startswith("webcal://"):
        src = "https://" + src[9:]
    if "://" in src:
        if not src.lower().startswith("https://"):
            raise SourceError("https?")
        req = urllib.request.Request(src, headers={"User-Agent": "inkvault", "Accept": "text/calendar"})
        try:
            with (opener or _https_opener()).open(req, timeout=timeout) as r:
                data = r.read(MAX_ICS + 1)
        except urllib.error.HTTPError as e:
            raise SourceError("http %d" % e.code)
        except TimeoutError:
            raise SourceError("timeout")
        except (urllib.error.URLError, OSError, ValueError):
            raise SourceError("net err")
    else:
        try:
            with open(os.path.expanduser(src), "rb") as f:
                data = f.read(MAX_ICS + 1)
        except OSError:
            raise SourceError("no file")
    if len(data) > MAX_ICS:
        raise SourceError("too big")
    return data.decode("utf-8", "replace")


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise urllib.error.URLError("redirect away from https")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _https_opener():
    return urllib.request.build_opener(_HttpsOnly, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def fetch_next(src, now=None, local=None, opener=None):
    """Occurrences from now - NOW_GRACE_S to the next 24 h plus the time this list may be used (KEEP_S)."""
    now = time.time() if now is None else now
    events = parse_ics(read_ics(src, opener=opener))
    return occurrences(events, now - NOW_GRACE_S, now + WINDOW_S + KEEP_S["next"], local)


def _local_dt(t, local=None):
    return datetime.fromtimestamp(t, local) if local else datetime.fromtimestamp(t)


def next_gauge(occ, now=None, local=None):
    """(label, pct, text) of the next event: label = its start, text = its title."""
    now = time.time() if now is None else now
    best = None
    for t, all_day, title in occ:
        if t > now + WINDOW_S:
            break
        if (all_day and t > now) or (not all_day and t >= now - NOW_GRACE_S):
            best = (t, all_day, title)
            break
    if best is None:
        return ("next", None, "none")
    t, all_day, title = best
    mins = (t - now) / 60.0
    pct = 100 if mins <= 0 else (int(round(100 - mins * 100 / 60)) if mins < 60 else 0)
    if all_day:
        label = "tomorrow"
    elif t <= now:
        label = "now"
    else:
        dt = _local_dt(t, local)
        label = dt.strftime("%H:%M")
        if dt.date() != _local_dt(now, local).date():
            label = "tm " + label
    return (label, max(0, min(100, pct)), clean(title) or "event")


# -- mail -----------------------------------------------------------------------------------------------------

def parse_mail(spec):
    """'imaps://user@host:port/box' -> ("imap", user, host, port, box); a path -> ("maildir", path).
    ValueError for anything else (plain imap://, a password in the address, other schemes)."""
    spec = (spec or "").strip()
    if not spec:
        raise ValueError("empty")
    if "://" not in spec:
        if "\0" in spec or "\n" in spec or len(spec) > 4096:
            raise ValueError("path")
        return ("maildir", spec)
    u = urlsplit(spec)
    if u.scheme.lower() != "imaps" or u.password is not None or u.query or u.fragment:
        raise ValueError("only imaps://user@host[:port][/mailbox], no password")
    host = u.hostname or ""
    if not HOST_RE.match(host):
        raise ValueError("host")
    port = u.port or 993                          # ValueError for a bad port
    box = unquote(u.path.lstrip("/")) or "INBOX"
    if len(box) > 200 or any(ord(c) < 0x20 for c in box):
        raise ValueError("mailbox")
    user = unquote(u.username) if u.username else None
    return ("imap", user, host, port, box)


def count_maildir(path):
    """Unread mails: every file in new/ and the files in cur/ without the S (seen) or T (trashed) flag."""
    p = os.path.expanduser(path)
    try:
        names = os.listdir(os.path.join(p, "new"))
    except OSError:
        raise SourceError("no dir")
    n = sum(1 for x in names if not x.startswith("."))
    try:
        cur = os.listdir(os.path.join(p, "cur"))
    except OSError:
        cur = []
    for x in cur:
        if x.startswith(".") or ":2," not in x:
            continue
        flags = x.rpartition(":2,")[2]
        if "S" not in flags and "T" not in flags:
            n += 1
    return n


def netrc_login(host, user=None, path=None):
    """(login, password) for host from ~/.netrc (or path)."""
    try:
        n = netrc.netrc(path)
    except FileNotFoundError:
        raise SourceError("no netrc")
    except (netrc.NetrcParseError, OSError):
        raise SourceError("netrc?")
    a = n.authenticators(host)
    if not a or not a[2]:
        raise SourceError("no pass")
    login = a[0]
    if user and login and login != user:
        raise SourceError("no pass")
    return user or login, a[2]


def count_imap(user, host, port=993, box="INBOX", imap=None, netrc_path=None, timeout=TIMEOUT_S["imap"]):
    login, password = netrc_login(host, user, netrc_path)
    if not login:
        raise SourceError("no user")
    factory = imap or imaplib.IMAP4_SSL
    try:
        m = factory(host, port, ssl_context=ssl.create_default_context(), timeout=timeout)
    except TimeoutError:
        raise SourceError("timeout")
    except (OSError, imaplib.IMAP4.error):
        raise SourceError("net err")
    try:
        try:
            m.login(login, password)
        except imaplib.IMAP4.error:
            raise SourceError("login")
        mailbox = '"%s"' % box.replace("\\", "\\\\").replace('"', '\\"') if (" " in box or '"' in box) else box
        typ, _ = m.select(mailbox, readonly=True)
        if typ != "OK":
            raise SourceError("no box")
        typ, data = m.search(None, "UNSEEN")
        if typ != "OK":
            raise SourceError("imap err")
        return len(data[0].split()) if data and data[0] else 0
    except TimeoutError:
        raise SourceError("timeout")
    except imaplib.IMAP4.error:
        raise SourceError("imap err")
    except OSError:
        raise SourceError("net err")
    finally:
        try:
            m.logout()
        except Exception:
            pass


def mail_gauge(n):
    n = max(0, int(n))
    return ("mail", min(100, int(round(100 * n / MAIL_CAP))), "%d new" % min(n, 9999))


# -- cmd ------------------------------------------------------------------------------------------------------

def _gauge(label, pct, text):
    label = clean(label)
    if not label:
        return None
    try:
        p = _pct(pct)
    except ValueError:
        return None
    return (label, p, clean("" if text is None else text))


def parse_cmd_output(out):
    """[(label, pct, text)] from JSON (an object or a list of them) or from lines 'label pct text'."""
    s = (out or "").strip()
    if not s:
        return []
    gauges = []
    if s[0] in "[{":
        try:
            d = json.loads(s)
        except ValueError:
            raise SourceError("bad out")
        for it in (d if isinstance(d, list) else [d]):
            if isinstance(it, dict):
                g = _gauge(it.get("label"), it.get("pct"), it.get("text"))
                if g:
                    gauges.append(g)
    else:
        for line in s.splitlines():
            parts = line.split(None, 2)
            if parts:
                g = _gauge(parts[0], parts[1] if len(parts) > 1 else None, parts[2] if len(parts) > 2 else "")
                if g:
                    gauges.append(g)
    if not gauges:
        raise SourceError("bad out")
    return gauges[:MAX_GAUGES]


def run_cmd(cmd, run=subprocess.run, timeout=TIMEOUT_S["cmd"]):
    try:
        argv = shlex.split(cmd)
    except ValueError:
        raise SourceError("bad cmd")
    if not argv:
        raise SourceError("unset")
    try:
        r = run([os.path.expanduser(argv[0])] + argv[1:], capture_output=True, timeout=timeout,
                stdin=subprocess.DEVNULL, cwd=os.path.expanduser("~"))
    except subprocess.TimeoutExpired:
        raise SourceError("timeout")
    except OSError:
        raise SourceError("no cmd")
    if r.returncode != 0:
        raise SourceError("exit %d" % r.returncode if 0 < r.returncode < 1000 else "err")
    out = r.stdout or b""
    if isinstance(out, bytes):
        out = out[:MAX_OUT].decode("utf-8", "replace")
    return parse_cmd_output(out[:MAX_OUT])


# -- the sources together -------------------------------------------------------------------------------------

def _setting(settings, key):
    try:
        v = settings.get(key) if settings is not None else None
    except KeyError:
        v = None
    return v.strip() if isinstance(v, str) else ""


class PageSources:
    """The gauges ci, next, mail and cmd for hostpage.Sources. The keyword arguments replace the outside world
    in tests (sync=True runs every poll inline)."""

    def __init__(self, settings=None, sync=False, run=subprocess.run, which=shutil.which, imap=None,
                 netrc_path=None, opener=None, local=None, clock=time.time, mono=time.monotonic):
        self.settings, self.sync = settings, sync
        self.run, self.which, self.imap, self.netrc_path, self.opener = run, which, imap, netrc_path, opener
        self.local, self.clock, self.mono = local, clock, mono
        self._polls = {}
        self._mu = threading.Lock()

    def _poll(self, name, key, fn):
        with self._mu:
            p = self._polls.get(name)
            if p is None or p.key != key:                 # a new setting: start over
                kind = key[0]
                p = Poll(key, fn, EVERY_S[kind], KEEP_S[kind], sync=self.sync, clock=self.mono)
                self._polls[name] = p
        return p.get()

    def ci(self):
        repo = _setting(self.settings, "page_ci_repo")
        if not repo:
            return [("ci", None, "unset")]
        r = self._poll("ci", ("ci", repo), lambda: fetch_ci(repo, self.run, self.which))
        if r is None:
            return [("ci", None, "...")]
        return [ci_gauge(r[1], self.clock()) if r[0] == "ok" else ("ci", None, r[1])]

    def next(self):
        src = _setting(self.settings, "page_ics")
        if not src:
            return [("next", None, "unset")]
        r = self._poll("next", ("next", src), lambda: fetch_next(src, self.clock(), self.local, self.opener))
        if r is None:
            return [("next", None, "...")]
        return [next_gauge(r[1], self.clock(), self.local) if r[0] == "ok" else ("next", None, r[1])]

    def mail(self):
        spec = _setting(self.settings, "page_mail")
        if not spec:
            return [("mail", None, "unset")]
        try:
            m = parse_mail(spec)
        except ValueError:
            return [("mail", None, "bad set")]
        if m[0] == "maildir":
            r = self._poll("mail", ("maildir", spec), lambda: count_maildir(m[1]))
        else:
            r = self._poll("mail", ("imap", spec), lambda: count_imap(m[1], m[2], m[3], m[4], self.imap,
                                                                     self.netrc_path))
        if r is None:
            return [("mail", None, "...")]
        return [mail_gauge(r[1]) if r[0] == "ok" else ("mail", None, r[1])]

    def cmd(self, free=MAX_GAUGES):
        cmd = _setting(self.settings, "page_cmd")
        if free <= 0:
            return []
        if not cmd:
            return [("cmd", None, "unset")]
        r = self._poll("cmd", ("cmd", cmd), lambda: run_cmd(cmd, self.run))
        if r is None:
            return [("cmd", None, "...")]
        return list(r[1])[:free] if r[0] == "ok" else [("cmd", None, r[1])]

    def gauges(self, name, free=MAX_GAUGES):
        """[(label, pct, text)] of one source; never raises."""
        try:
            if name == "cmd":
                return self.cmd(free)
            return {"ci": self.ci, "next": self.next, "mail": self.mail}[name]()
        except Exception:
            return [(name, None, "err")]
