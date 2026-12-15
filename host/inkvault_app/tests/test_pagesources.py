"""Status page sources on the computer (pagesources.py): CI through gh, the calendar, mail, a command."""
import imaplib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from inkvault_agent.link import wire
from inkvault_app import pagesources as ps
from inkvault_app import settings as st
from inkvault_app.hostpage import GAUGES, Sources
from inkvault_app.pagesources import (PageSources, Poll, SourceError, ci_gauge, count_imap, count_maildir,
                                      next_gauge, occurrences, parse_cmd_output, parse_ics, parse_mail, unfold)

UTC = timezone.utc
BERLIN = ZoneInfo("Europe/Berlin")


def utc(*a):
    return datetime(*a, tzinfo=UTC).timestamp()


class Settings(dict):
    def get(self, k, default=None):
        return dict.get(self, k, default)


class Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class FakeRun:
    """subprocess.run stand-in: records argv, answers with a Proc or raises."""

    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def tmpdir(test):
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d)
    return d


class CleanTests(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(ps.clean("  Café\tmeeting  room "), "Cafe mee")
        self.assertEqual(ps.clean("日本"), "")
        self.assertEqual(SourceError("").text, "err")


class CiTests(unittest.TestCase):
    NOW = utc(2026, 12, 15, 10, 0)

    def fetch(self, answer, which=lambda n: "/usr/bin/gh"):
        return ps.fetch_ci("owner/repo", FakeRun(answer), which)

    def test_command_and_parse(self):
        run = FakeRun(Proc(0, json.dumps([{"status": "completed", "conclusion": "success", "workflowName": "CI",
                                            "createdAt": "2026-12-15T09:50:00Z"}])))
        r = ps.fetch_ci("owner/repo", run, lambda n: "/usr/bin/gh")
        argv, kw = run.calls[0]
        self.assertEqual(argv[:6], ["/usr/bin/gh", "run", "list", "--repo", "owner/repo", "--limit"])
        self.assertIn("status,conclusion,workflowName,createdAt", argv)
        self.assertTrue(kw["timeout"] > 0)
        self.assertEqual(kw["env"]["GH_PROMPT_DISABLED"], "1")
        self.assertEqual(ci_gauge(r, self.NOW), ("ci", 100, "ok"))
        self.assertIsNone(self.fetch(Proc(0, "[]")))

    def test_errors(self):
        for answer, which, text in (
                (Proc(0, "[]"), lambda n: None, "no gh"),
                (Proc(1, "", "To get started with GitHub CLI, please run:  gh auth login"), None, "gh auth"),
                (Proc(1, "", "HTTP 404: Not Found"), None, "gh err"),
                (Proc(0, "not json"), None, "gh err"),
                (subprocess.TimeoutExpired("gh", 20), None, "timeout"),
                (FileNotFoundError(), None, "no gh")):
            with self.assertRaises(SourceError) as e:
                self.fetch(answer, which or (lambda n: "/usr/bin/gh"))
            self.assertEqual(e.exception.text, text)

    def test_gauge(self):
        g = lambda **r: ci_gauge(dict(createdAt="2026-12-15T09:57:00Z", **r), self.NOW)
        self.assertEqual(g(status="completed", conclusion="failure"), ("ci", 0, "FAIL"))
        self.assertEqual(g(status="completed", conclusion="timed_out"), ("ci", 0, "FAIL"))
        self.assertEqual(g(status="completed", conclusion="cancelled"), ("ci", 0, "cancel"))
        self.assertEqual(g(status="completed", conclusion="skipped"), ("ci", None, "skip"))
        self.assertEqual(g(status="queued"), ("ci", 0, "queued"))
        self.assertEqual(g(status="in_progress"), ("ci", 30, "run 3m"))
        self.assertEqual(ci_gauge({"status": "in_progress", "createdAt": "2026-12-15T07:00:00Z"}, self.NOW),
                         ("ci", 90, "run 3h"))
        self.assertEqual(ci_gauge(None), ("ci", None, "no runs"))


class IcsParseTests(unittest.TestCase):
    def test_unfold_and_escapes(self):
        text = ("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20261215T143000Z\r\nSUMMARY:Stand\r\n up\\, daily\\n"
                "\r\n\tteam\r\nBEGIN:VALARM\r\nSUMMARY:alarm text\r\nDTSTART:20000101T000000Z\r\nEND:VALARM\r\n"
                "END:VEVENT\r\nEND:VCALENDAR\r\n")
        self.assertIn("SUMMARY:Standup\\, daily\\nteam", unfold(text))
        ev = parse_ics(text)
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].title, "Standup, daily team")
        self.assertEqual(ev[0].start, datetime(2026, 12, 15, 14, 30, tzinfo=UTC))

    def test_quoted_params_and_tzid(self):
        ev = parse_ics('BEGIN:VEVENT\nDTSTART;X-NAME="a:b;c";TZID=Europe/Berlin:20261215T143000\n'
                       'DTEND;TZID="/Europe/Berlin":20261215T150000\nSUMMARY:x\nEND:VEVENT\n')[0]
        self.assertEqual(ev.start.timestamp(), utc(2026, 12, 15, 13, 30))
        self.assertEqual(ev.end.timestamp(), utc(2026, 12, 15, 14, 0))
        win = parse_ics("BEGIN:VEVENT\nDTSTART;TZID=W. Europe Standard Time:20260715T143000\nEND:VEVENT\n")[0]
        self.assertEqual(win.start.timestamp(), utc(2026, 7, 15, 12, 30))          # summer time
        unknown = parse_ics("BEGIN:VEVENT\nDTSTART;TZID=Nowhere/Land:20261215T143000\nEND:VEVENT\n")[0]
        self.assertIsNone(unknown.start.tzinfo)                                     # floating: local time

    def test_all_day_and_broken(self):
        evs = parse_ics("BEGIN:VEVENT\nDTSTART;VALUE=DATE:20261216\nSUMMARY:Holiday\nEND:VEVENT\n"
                        "BEGIN:VEVENT\nDTSTART:garbage\nEND:VEVENT\nBEGIN:VEVENT\nSUMMARY:no start\nEND:VEVENT\n"
                        "junk line without colon\nBEGIN:VEVENT\nDTSTART:20261215T100000Z\nDURATION:PT1H30M\n"
                        "STATUS:CANCELLED\nEND:VEVENT\n")
        self.assertEqual(len(evs), 2)
        self.assertTrue(evs[0].all_day)
        self.assertEqual(evs[1].end, datetime(2026, 12, 15, 11, 30, tzinfo=UTC))
        self.assertTrue(evs[1].cancelled)
        self.assertEqual(occurrences(evs, 0, 4e9, UTC), [(utc(2026, 12, 16), True, "Holiday")])


def ics(*events):
    return "BEGIN:VCALENDAR\n" + "".join("BEGIN:VEVENT\n%s\nEND:VEVENT\n" % e.strip() for e in events) + \
           "END:VCALENDAR\n"


class RruleTests(unittest.TestCase):
    def occ(self, text, lo, hi, local=UTC):
        return [t for t, _a, _s in occurrences(parse_ics(text), lo, hi, local)]

    def test_daily_interval_count_until(self):
        base = "DTSTART:20261201T090000Z\nSUMMARY:d\n"
        days = lambda ts: [datetime.fromtimestamp(t, UTC).day for t in ts]
        lo, hi = utc(2026, 12, 1), utc(2026, 12, 31)
        self.assertEqual(days(self.occ(ics(base + "RRULE:FREQ=DAILY;COUNT=3"), lo, hi)), [1, 2, 3])
        self.assertEqual(days(self.occ(ics(base + "RRULE:FREQ=DAILY;INTERVAL=10"), lo, hi)), [1, 11, 21])
        self.assertEqual(days(self.occ(ics(base + "RRULE:FREQ=DAILY;UNTIL=20261204T090000Z"), lo, hi)),
                         [1, 2, 3, 4])
        self.assertEqual(days(self.occ(ics(base + "RRULE:FREQ=DAILY;UNTIL=20261203"), lo, hi)), [1, 2, 3])
        # 2026-12-01 is a Tuesday; weekdays only, counted 5
        self.assertEqual(days(self.occ(ics(base + "RRULE:FREQ=DAILY;BYDAY=MO,TU,WE,TH,FR;COUNT=5"), lo, hi)),
                         [1, 2, 3, 4, 7])

    def test_daily_far_from_start(self):
        t = self.occ(ics("DTSTART:20100101T080000Z\nRRULE:FREQ=DAILY"), utc(2026, 12, 15), utc(2026, 12, 16, 12))
        self.assertEqual(t, [utc(2026, 12, 15, 8), utc(2026, 12, 16, 8)])

    def test_weekly_byday_interval_exdate(self):
        text = ics("DTSTART;TZID=Europe/Berlin:20261103T100000\nRRULE:FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH\n"
                   "EXDATE;TZID=Europe/Berlin:20261119T100000\nSUMMARY:w")
        got = [datetime.fromtimestamp(t, BERLIN).strftime("%m-%d %H:%M")
               for t in self.occ(text, utc(2026, 11, 1), utc(2026, 12, 6))]
        self.assertEqual(got, ["11-03 10:00", "11-05 10:00", "11-17 10:00", "12-01 10:00", "12-03 10:00"])

    def test_weekly_dst_wall_clock(self):
        text = ics("DTSTART;TZID=Europe/Berlin:20261020T090000\nRRULE:FREQ=WEEKLY;COUNT=3")
        self.assertEqual(self.occ(text, 0, 4e9), [utc(2026, 10, 20, 7), utc(2026, 10, 27, 8), utc(2026, 11, 3, 8)])

    def test_weekly_until_and_count(self):
        text = ics("DTSTART:20261201T090000Z\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU;UNTIL=20261208T090000Z")
        self.assertEqual(self.occ(text, 0, 4e9), [utc(2026, 12, 1, 9), utc(2026, 12, 7, 9), utc(2026, 12, 8, 9)])
        text = ics("DTSTART:20261201T090000Z\nRRULE:FREQ=WEEKLY;BYDAY=TU,FR;COUNT=3")
        self.assertEqual(self.occ(text, 0, 4e9), [utc(2026, 12, 1, 9), utc(2026, 12, 4, 9), utc(2026, 12, 8, 9)])

    def test_override_and_unsupported(self):
        text = ics("UID:a\nDTSTART:20261214T090000Z\nRRULE:FREQ=DAILY;COUNT=3\nSUMMARY:daily",
                   "UID:a\nRECURRENCE-ID:20261215T090000Z\nDTSTART:20261215T110000Z\nSUMMARY:moved",
                   "UID:b\nDTSTART:20261201T080000Z\nRRULE:FREQ=MONTHLY;BYDAY=1MO\nSUMMARY:monthly",
                   "UID:c\nDTSTART:20261216T080000Z\nRRULE:FREQ=WEEKLY;BYSETPOS=1\nSUMMARY:odd")
        got = [(datetime.fromtimestamp(t, UTC).strftime("%d %H"), s)
               for t, _a, s in occurrences(parse_ics(text), 0, 4e9, UTC)]
        self.assertEqual(got, [("01 08", "monthly"), ("14 09", "daily"), ("15 11", "moved"), ("16 08", "odd"),
                               ("16 09", "daily")])

    def test_all_day_weekly(self):
        text = ics("DTSTART;VALUE=DATE:20261201\nRRULE:FREQ=WEEKLY;COUNT=2\nSUMMARY:bins")
        self.assertEqual(occurrences(parse_ics(text), 0, 4e9, UTC),
                         [(utc(2026, 12, 1), True, "bins"), (utc(2026, 12, 8), True, "bins")])


class NextGaugeTests(unittest.TestCase):
    NOW = utc(2026, 12, 15, 14, 0)

    def gauge(self, text, now=None):
        now = now or self.NOW
        return next_gauge(occurrences(parse_ics(text), now - 300, now + 90000, UTC), now, UTC)

    def test_next(self):
        text = ics("DTSTART:20261215T120000Z\nSUMMARY:earlier", "DTSTART:20261215T143000Z\nSUMMARY:Standup daily",
                   "DTSTART:20261215T160000Z\nSUMMARY:later", "DTSTART;VALUE=DATE:20261215\nSUMMARY:today all day")
        self.assertEqual(self.gauge(text), ("14:30", 50, "Standup"))
        self.assertEqual(self.gauge(text, self.NOW + 1800), ("now", 100, "Standup"))
        self.assertEqual(self.gauge(text, self.NOW + 1800 + 240), ("now", 100, "Standup"))
        self.assertEqual(self.gauge(text, self.NOW + 1800 + 400), ("16:00", 0, "later"))

    def test_tomorrow_and_none(self):
        self.assertEqual(self.gauge(ics("DTSTART:20261216T090000Z\nSUMMARY:Dentist")), ("tm 09:00", 0, "Dentist"))
        self.assertEqual(self.gauge(ics("DTSTART;VALUE=DATE:20261216\nSUMMARY:Birthday")),
                         ("tomorrow", 0, "Birthday"))
        self.assertEqual(self.gauge(ics("DTSTART:20261216T150000Z\nSUMMARY:too far")), ("next", None, "none"))
        self.assertEqual(self.gauge(ics("DTSTART:20261215T150000Z")), ("15:00", 0, "event"))
        self.assertEqual(self.gauge(""), ("next", None, "none"))

    def test_local_file_and_url(self):
        d = tmpdir(self)
        p = os.path.join(d, "cal.ics")
        with open(p, "w") as f:
            f.write(ics("DTSTART;TZID=Europe/Berlin:20261215T153000\nSUMMARY:Review"))
        occ = ps.fetch_next(p, self.NOW, UTC)
        self.assertEqual(next_gauge(occ, self.NOW, UTC), ("14:30", 50, "Review"))
        with self.assertRaises(SourceError) as e:
            ps.fetch_next(os.path.join(d, "missing.ics"), self.NOW, UTC)
        self.assertEqual(e.exception.text, "no file")
        with self.assertRaises(SourceError) as e:
            ps.read_ics("http://example.invalid/cal.ics")
        self.assertEqual(e.exception.text, "https?")

        class Resp:
            def __init__(self, data):
                self.data = data

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return self.data[:n]

        class Opener:
            def __init__(self):
                self.urls = []

            def open(self, req, timeout=None):
                self.urls.append((req.full_url, timeout))
                return Resp(ics("DTSTART:20261215T141500Z\nSUMMARY:Call").encode())
        o = Opener()
        occ = ps.fetch_next("webcal://cal.example.invalid/x.ics", self.NOW, UTC, opener=o)
        self.assertEqual(o.urls[0][0], "https://cal.example.invalid/x.ics")
        self.assertTrue(o.urls[0][1])
        self.assertEqual(next_gauge(occ, self.NOW, UTC), ("14:15", 75, "Call"))


class MailTests(unittest.TestCase):
    def test_parse_mail(self):
        self.assertEqual(parse_mail("~/Maildir"), ("maildir", "~/Maildir"))
        self.assertEqual(parse_mail("imaps://me%40example.org@imap.example.org"),
                         ("imap", "me@example.org", "imap.example.org", 993, "INBOX"))
        self.assertEqual(parse_mail("imaps://imap.example.org:1993/Work%20mail"),
                         ("imap", None, "imap.example.org", 1993, "Work mail"))
        for bad in ("imap://h", "imaps://u:pw@h", "https://h", "imaps://", "imaps://h:99999", "", "a\nb"):
            with self.assertRaises(ValueError, msg=bad):
                parse_mail(bad)

    def test_maildir(self):
        d = tmpdir(self)
        for sub in ("new", "cur", "tmp"):
            os.mkdir(os.path.join(d, sub))
        for name in ("new/1.a", "new/2.b", "new/.hidden", "cur/3.c:2,", "cur/4.d:2,S", "cur/5.e:2,FS",
                     "cur/6.f:2,F", "cur/7.g:2,T", "cur/8.h", "tmp/9.i"):
            open(os.path.join(d, name), "w").close()
        self.assertEqual(count_maildir(d), 4)
        with self.assertRaises(SourceError) as e:
            count_maildir(os.path.join(d, "missing"))
        self.assertEqual(e.exception.text, "no dir")

    def netrc(self, text):
        p = os.path.join(tmpdir(self), "netrc")
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, 0o600)
        return p

    def test_imap(self):
        seen = {}

        class FakeImap:
            def __init__(self, host, port, ssl_context=None, timeout=None):
                seen.update(host=host, port=port, timeout=timeout, ctx=ssl_context is not None)

            def login(self, user, password):
                seen["login"] = (user, password)
                if password != "s3cret":
                    raise imaplib.IMAP4.error("bad")

            def select(self, box, readonly=False):
                seen["select"] = (box, readonly)
                return "OK", [b"12"]

            def search(self, charset, crit):
                seen["search"] = crit
                return "OK", [b"3 5 9"]

            def logout(self):
                seen["logout"] = True
        nrc = self.netrc("machine imap.example.org login me password s3cret\n")
        self.assertEqual(count_imap(None, "imap.example.org", 993, "INBOX", FakeImap, nrc), 3)
        self.assertEqual(seen["login"], ("me", "s3cret"))
        self.assertEqual(seen["select"], ("INBOX", True))
        self.assertEqual(seen["search"], "UNSEEN")
        self.assertTrue(seen["logout"] and seen["ctx"] and seen["timeout"])
        self.assertEqual(count_imap("me", "imap.example.org", 993, "Work mail", FakeImap, nrc), 3)
        self.assertEqual(seen["select"][0], '"Work mail"')
        for user, host, path, text in (("other", "imap.example.org", nrc, "no pass"),
                                       (None, "imap.other.org", nrc, "no pass"),
                                       (None, "imap.example.org", "/nonexistent/netrc", "no netrc")):
            with self.assertRaises(SourceError) as e:
                count_imap(user, host, 993, "INBOX", FakeImap, path)
            self.assertEqual(e.exception.text, text)
        bad = self.netrc("machine imap.example.org login me password wrong\n")
        with self.assertRaises(SourceError) as e:
            count_imap(None, "imap.example.org", 993, "INBOX", FakeImap, bad)
        self.assertEqual(e.exception.text, "login")

        def down(*a, **kw):
            raise ConnectionRefusedError()
        with self.assertRaises(SourceError) as e:
            count_imap(None, "imap.example.org", 993, "INBOX", down, nrc)
        self.assertEqual(e.exception.text, "net err")

    def test_gauge(self):
        self.assertEqual(ps.mail_gauge(0), ("mail", 0, "0 new"))
        self.assertEqual(ps.mail_gauge(3), ("mail", 30, "3 new"))
        self.assertEqual(ps.mail_gauge(250), ("mail", 100, "250 new"))


class CmdTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_cmd_output('{"label": "build", "pct": 40.4, "text": "3/8"}'), [("build", 40, "3/8")])
        self.assertEqual(parse_cmd_output('[{"label": "a", "pct": null, "text": 5}, {"label": "verylonglabel",'
                                          ' "pct": 250, "text": "x"}, {"pct": 1}, "junk"]'),
                         [("a", None, "5"), ("verylong", 100, "x")])
        self.assertEqual(parse_cmd_output("queue 12 12 jobs\nbackup - ok\nbad notanumber x\nsolo\n"),
                         [("queue", 12, "12 jobs"), ("backup", None, "ok"), ("solo", None, "")])
        self.assertEqual(parse_cmd_output("  "), [])
        for bad in ("{not json", '{"pct": 3}', "[]"):
            with self.assertRaises(SourceError, msg=bad):
                parse_cmd_output(bad)

    def test_run(self):
        run = FakeRun(Proc(0, b"load 20 ok\n"))
        self.assertEqual(ps.run_cmd("~/bin/status --short 'a b'", run), [("load", 20, "ok")])
        argv, kw = run.calls[0]
        self.assertEqual(argv[1:], ["--short", "a b"])
        self.assertFalse(argv[0].startswith("~"))
        self.assertTrue(kw["timeout"] > 0)
        self.assertNotIn("shell", kw)
        for answer, text in ((Proc(2, b""), "exit 2"), (subprocess.TimeoutExpired("x", 10), "timeout"),
                             (FileNotFoundError(), "no cmd"), (Proc(0, b"{bad"), "bad out")):
            with self.assertRaises(SourceError) as e:
                ps.run_cmd("x", FakeRun(answer))
            self.assertEqual(e.exception.text, text)
        with self.assertRaises(SourceError):
            ps.run_cmd("'unclosed", run)


class PollTests(unittest.TestCase):
    def test_interval_keep_and_errors(self):
        clock = [0.0]
        calls = []

        def fn():
            calls.append(clock[0])
            if len(calls) == 2:
                raise SourceError("net err")
            if len(calls) == 3:
                raise RuntimeError("boom")
            return len(calls)
        p = Poll(("k",), fn, every_s=60, keep_s=100, sync=True, clock=lambda: clock[0])
        self.assertEqual(p.get(), ("ok", 1))
        clock[0] = 30
        self.assertEqual(p.get(), ("ok", 1))                  # not due yet
        clock[0] = 61
        self.assertEqual(p.get(), ("ok", 1))                  # failed, the good value is kept
        clock[0] = 200
        self.assertEqual(p.get(), ("err", "err"))             # too old to keep
        self.assertEqual(calls, [0.0, 61, 200])

    def test_background_never_blocks(self):
        gate = threading.Event()
        p = Poll(("k",), lambda: gate.wait(5) and 7, every_s=60)
        self.assertIsNone(p.get(wait_s=0.05))                 # still running: no value, no long wait
        gate.set()
        p._done.wait(5)
        self.assertEqual(p.get(), ("ok", 7))


class SourcesTests(unittest.TestCase):
    class Load:
        def sample(self):
            return 10, 20

    def make(self, settings, **kw):
        s = Settings(settings)
        return Sources(s, load=self.Load(), extra=PageSources(s, sync=True, **kw))

    def test_unset_and_order(self):
        src = self.make({})
        self.assertEqual(src.gauges(["ci", "cpu", "next", "mail", "cmd"]),
                         [("ci", None, "unset"), ("cpu", 10, "10%"), ("next", None, "unset"),
                          ("mail", None, "unset"), ("cmd", None, "unset")])

    def test_cmd_takes_free_slots(self):
        out = json.dumps([{"label": "j%d" % i, "pct": i, "text": "t"} for i in range(6)]).encode()
        src = self.make({"page_cmd": "status"}, run=FakeRun(Proc(0, out)))
        g = src.gauges(["cmd", "cpu", "ram", "cpu"])
        self.assertEqual(len(g), 6)
        self.assertEqual([x[0] for x in g], ["j0", "j1", "j2", "j3", "cpu", "ram"])
        g = src.gauges(["cpu", "ram", "temp", "disk", "cmd"])
        wire.encode_host_page(g)                              # always something the device takes
        self.assertLessEqual(len(g), 6)

    def test_all_sources_and_errors(self):
        d = tmpdir(self)
        os.mkdir(os.path.join(d, "new"))
        open(os.path.join(d, "new", "m1"), "w").close()
        run = FakeRun(Proc(0, json.dumps([{"status": "completed", "conclusion": "failure"}])))
        src = self.make({"page_ci_repo": "o/r", "page_mail": d, "page_ics": os.path.join(d, "none.ics")},
                        run=run, which=lambda n: "/bin/gh")
        g = src.gauges(["ci", "mail", "next"])
        self.assertEqual(g, [("ci", 0, "FAIL"), ("mail", 10, "1 new"), ("next", None, "no file")])
        wire.encode_host_page(g)
        src.extra.mail = lambda: 1 / 0                        # a bug in a source: the page goes on
        self.assertEqual(src.gauges(["mail", "cpu"]), [("mail", None, "err"), ("cpu", 10, "10%")])

    def test_setting_change_polls_again(self):
        run = FakeRun(Proc(0, b"a 1 x"))
        s = Settings({"page_cmd": "one"})
        extra = PageSources(s, sync=True, run=run)
        extra.gauges("cmd")
        extra.gauges("cmd")
        self.assertEqual(len(run.calls), 1)                   # cached
        s["page_cmd"] = "two"
        extra.gauges("cmd")
        self.assertEqual(len(run.calls), 2)


class SettingsTests(unittest.TestCase):
    def test_gauge_lists_agree(self):
        self.assertEqual(tuple(st.PAGE_GAUGES), tuple(GAUGES))

    def test_validation(self):
        ok = (("page_gauges", "cpu,ci,next,mail,cmd"), ("page_ci_repo", "owner/name"), ("page_ci_repo", ""),
              ("page_ics", "~/cal.ics"), ("page_ics", "https://example.org/c.ics"), ("page_ics", "webcal://x/y"),
              ("page_mail", "~/Maildir"), ("page_mail", "imaps://me@imap.example.org/INBOX"),
              ("page_cmd", "~/bin/status --json"), ("page_cmd", ""))
        bad = (("page_gauges", "cpu,bogus"), ("page_ci_repo", "owner"), ("page_ci_repo", "a/b; rm"),
               ("page_ics", "http://example.org/c.ics"), ("page_ics", "ftp://x"), ("page_ics", "a\nb"),
               ("page_mail", "imap://host"), ("page_mail", "imaps://me:pw@host"), ("page_cmd", "a\nb"),
               ("page_cmd", 5), ("page_ics", None))
        for k, v in ok:
            self.assertTrue(st._valid(k, v), (k, v))
        for k, v in bad:
            self.assertFalse(st._valid(k, v), (k, v))

    def test_api_cannot_set_command(self):
        from inkvault_app.daemon import USER_SETTINGS
        self.assertIn("page_ics", USER_SETTINGS)
        self.assertNotIn("page_cmd", USER_SETTINGS)
        self.assertNotIn("limits_file", USER_SETTINGS)
        for k in ("page_ci_repo", "page_ics", "page_mail", "page_cmd"):
            self.assertEqual(st.DEFAULTS[k], "")


if __name__ == "__main__":
    unittest.main()
