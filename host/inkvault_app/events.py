"""In-memory event bus: the UI follows it over Server-Sent Events, tests read it directly.

Events never carry secrets: device screen lines, fill outcomes (field types, not values),
state changes and log lines.
"""
import os
import re
import threading
import time
from collections import deque

_HOME = os.path.expanduser("~").rstrip("/")


# Defense in depth: no card number leaves the daemon in an event, /api/state or an answer, whatever put it into a
# text: "•••• 1234". The masking is inkvault_agent.redact.mask_pan (any Luhn-valid 12-19-digit run with
# spaces / NBSP / thin spaces / dots / dashes). Kept apart first: device ids (8-8-8 hex,
# 24 digits, never a card) and "+" phone numbers in identity profiles.
_KEEP_RE = re.compile(r"\b[0-9A-F]{8}-[0-9A-F]{8}-[0-9A-F]{8}\b|\+\d[\d \u00a0().-]*\d")
try:
    from inkvault_agent.redact import mask_pan as _mask_pan
except ImportError:                                  # agent package missing: same rule, simpler grouping
    _PAN_RE = re.compile(r"(?<!\d)\d(?:[\s\u00a0\u2007\u2009\u202f./-]{0,2}\d){11,18}(?!\d)")

    def _luhn(digits):
        total = 0
        for i, ch in enumerate(reversed(digits)):
            d = int(ch)
            if i % 2:
                d = d * 2 - 9 if d > 4 else d * 2
            total += d
        return total % 10 == 0

    def _mask_pan(text):
        def one(m):
            digits = re.sub(r"\D", "", m.group(0))
            return "•••• " + digits[-4:] if _luhn(digits) else m.group(0)
        return _PAN_RE.sub(one, text)


def _mask_cards(text):
    if sum(c.isdigit() for c in text) < 12:
        return text
    out, last = [], 0
    for m in _KEEP_RE.finditer(text):
        out.append(_mask_pan(text[last:m.start()]))
        out.append(m.group(0))
        last = m.end()
    out.append(_mask_pan(text[last:]))
    return "".join(out)


def scrub(obj):
    """No absolute home path in anything the app shows or serves (names only): '/home/<user>/x' -> '~/x',
    and no card number: masked to its last 4 digits.
    Applied to every event and to /api/state (security: attack_app_api.py)."""
    if isinstance(obj, str):
        if _HOME and len(_HOME) > 1 and _HOME in obj:
            obj = obj.replace(_HOME, "~")
        return _mask_cards(obj) if len(obj) >= 12 else obj
    if isinstance(obj, dict):
        return {k: scrub(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub(v) for v in obj]
    return obj


class Bus:
    def __init__(self, maxlen=300):
        self._events = deque(maxlen=maxlen)
        self._seq = 0
        self._cond = threading.Condition()
        self.hooks = []          # called after each publish, outside the lock: hook(event)

    def publish(self, kind, data=None):
        with self._cond:
            self._seq += 1
            ev = {"id": self._seq, "t": time.time(), "type": kind, "data": scrub(data or {})}
            self._events.append(ev)
            self._cond.notify_all()
        for hook in list(self.hooks):
            try:
                hook(ev)
            except Exception:    # a hook must never break the publisher
                pass
        return ev

    @property
    def last_id(self):
        with self._cond:
            return self._seq

    def since(self, after):
        with self._cond:
            return [e for e in self._events if e["id"] > after]

    def wait(self, after, timeout):
        """Events newer than `after`; waits up to `timeout` s for the first one."""
        with self._cond:
            self._cond.wait_for(lambda: self._seq > after, timeout)
            return [e for e in self._events if e["id"] > after]

    def wait_for(self, pred, timeout, after=0):
        """Test helper: first event (newer than `after`) with pred(ev) true, or None."""
        end = time.monotonic() + timeout
        seen = after
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return None
            for ev in self.wait(seen, left):
                seen = ev["id"]
                if pred(ev):
                    return ev
