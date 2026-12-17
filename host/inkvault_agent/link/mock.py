"""MockDevice: the Device API without the board, with the same policy.

    dev = MockDevice()                          # host/demo_vault.json, asks in the terminal
    dev = MockDevice(approve=True)              # tests: always allow (False: always refuse)
    fs = dev.fill_begin(plan)                   # raises Refused like the device
    fs.type_field(0)                            # prints "[would type username into focused field]"

Never prints or returns secret values: the vault file is synthetic demo data, but the mock
behaves like the device so the host code cannot come to rely on seeing values.
"""
import base64
import json
import os
import struct
import time

from . import otpauth, policy, wire
from .device import LinkError, Refused

DEFAULT_VAULT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                              "..", "..", "demo_vault.json"))
FILL_TIMEOUT_S = 60.0


DEMO_SUFFIX = ".localhost"


def rebase_url(url, base):
    """Demo vault URLs are written for *.localhost; base "demo.example" turns https://devhub.localhost/x into
    https://devhub.demo.example/x (app: bindings and other hosts unchanged)."""
    if not base or base == "localhost" or not isinstance(url, str) or "://" not in url:
        return url
    scheme, rest = url.split("://", 1)
    host, sep, tail = rest.partition("/")
    if host.endswith(DEMO_SUFFIX):
        host = host[:-len(DEMO_SUFFIX)] + "." + base.strip(".").lower()
    elif host == "localhost":
        host = base.strip(".").lower()
    return "%s://%s%s%s" % (scheme, host, sep, tail)


def load_vault(path, base=None):
    """Entries of a vault JSON file; base (or $INKVAULT_DEMO_BASE) moves the *.localhost URLs to that domain."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    entries = data["entries"] if isinstance(data, dict) else data
    base = base if base is not None else os.environ.get("INKVAULT_DEMO_BASE")
    if base:
        entries = [dict(e, url=rebase_url(e["url"], base)) if e.get("url") else e for e in entries]
    return entries


class MockFillSession:
    def __init__(self, dev, fill_id, entry, req, plan):
        self.dev, self.fill_id = dev, fill_id
        # only the entry's position: the values stay in the mock device, like on the board
        self._ix = next(i for i, e in enumerate(dev._vault) if e is entry)
        self.entry_title = entry.get("title", "")
        exp = entry.get("expires")                       # unix seconds or "YYYY-MM-DD" in the vault JSON
        self.expires_days = (wire.expiry_days(struct.unpack("<I", wire.encode_expires(exp))[0], time.time())
                             if exp else None)
        self.types = req["types"]
        self.n = len(self.types)
        self._after = req["after"]
        self._ids = [f.get("id") for f in plan.get("fields", [])]
        self.domain = req["domain"]
        self.typed = set()
        self.ended = False
        self.submitted = False
        self._last = time.monotonic()
        self.kind = req["kind"]
        self.flow = None              # (max_steps, ttl_s) for a flow grant
        self.steps = 0
        self.step_fields = set()
        self._grant_t0 = time.monotonic()

    def _check_active(self):
        if not self.ended and time.monotonic() - self._last > self.dev.fill_timeout_s:
            self._finish("expired (no field within %d s)" % self.dev.fill_timeout_s)
        if self.ended or self.dev._active is not self:
            raise LinkError(wire.STATUS[wire.NO_FILL], wire.NO_FILL)

    def index_of(self, field_id):
        return self._ids.index(field_id)

    def type_field(self, index, after=None, watch=None):
        """Like FillSession.type_field: secret fields go in chunks of 2, watch() before each next chunk."""
        if isinstance(index, str):
            index = self.index_of(index)
        self._check_active()
        if not 0 <= index < self.n or self.types[index] == 0 or index in self.typed or \
                (self.flow and index not in self.step_fields):
            raise LinkError(wire.STATUS[wire.VALUE], wire.VALUE)
        a = self._after[index] if after is None else wire.AFTER[after]
        t = self.types[index]
        present = policy.field_value_present(t, self.dev._vault[self._ix])
        key = {0: "", 1: " + Tab", 2: " + Enter"}[a]
        if not present:
            self.typed.add(index)
            self.dev.out("[nothing to type for %s: empty on the device]" % wire.FIELD_NAMES[t])
            self._last = time.monotonic()
            return False
        chunks = 1
        if t in wire.SECRET_TYPES:
            chunks = max(1, -(-self.dev._value_len(self._ix, t) // wire.CHUNK))
        for c in range(1, chunks):
            if watch is not None and not watch():
                self.dev.out("[stopped %s after chunk %d of %d]" % (wire.FIELD_NAMES[t], c, chunks))
                self.end()
                raise LinkError("aborted")
        self.typed.add(index)
        self.dev.out("[would type %s into focused field%s]" % (wire.FIELD_NAMES[t], key))
        time.sleep(self.dev.typing_s)
        self._last = time.monotonic()
        return True

    def step(self, domain, kind, fields):
        """Like FillSession.step: the same checks as the device."""
        self._check_active()
        idx = [self.index_of(f) if isinstance(f, str) else f for f in fields]
        why = None
        if not self.flow:
            raise LinkError(wire.STATUS[wire.NO_FILL], wire.NO_FILL)
        if time.monotonic() - self._grant_t0 > self.flow[1]:
            why = "sign-in time over"
        elif self.steps >= self.flow[0]:
            why = "too many steps"
        elif domain.strip().lower().rstrip(".") != self.domain:
            why = "sign-in moved to %s" % domain
        elif (wire.KINDS.get(kind, kind)) not in (wire.KINDS["login"], wire.KINDS["totp"]):
            why = "not a sign-in step"
        elif any(not 0 <= i < self.n or self.types[i] == 0 or i in self.typed for i in idx) or len(set(idx)) != len(idx):
            why = "a field asked again"
        if why:
            moved = why.startswith("sign-in moved")
            self.dev._log("moved" if moved else "refused", wire.REASON_NEW_CONFIRM, self.kind,
                          domain.strip().lower().rstrip(".") if moved else self.domain, self.entry_title,
                          self.types, set(self.typed), self.steps, "sign-in moved" if moved else why)
            self._finish(why)
            self.dev._active = None
            raise Refused(wire.REASON_NEW_CONFIRM)
        self.steps += 1
        self.step_fields = set(idx)
        self.dev._log("step", None, self.kind, self.domain, self.entry_title, self.types, set(idx), self.steps,
                      "2FA page" if wire.KINDS.get(kind, kind) == wire.KINDS["totp"] else "sign-in page")
        self.submitted = False
        self.dev.out("[device] step %d/%d: %s" % (self.steps, self.flow[0], ", ".join(wire.FIELD_NAMES[self.types[i]] for i in idx)))
        self._last = time.monotonic()
        return True

    def submit(self):
        """Enter alone, once, after every field was typed (like FILL_FIELD index 0xFF)."""
        self._check_active()
        need = {i for i, t in enumerate(self.types) if t}
        if self.flow:
            need = set(self.step_fields)
        if self.submitted or not need <= self.typed:
            raise LinkError(wire.STATUS[wire.VALUE], wire.VALUE)
        self.submitted = True
        self.dev.out("[would press Enter (submit)]")
        self._last = time.monotonic()
        return True

    def _finish(self, why):
        if self.ended:
            return
        self.ended = True
        need = {i for i, t in enumerate(self.types) if t}
        res = "typed" if need <= self.typed else "partial" if self.typed else "nothing"
        self.dev._log(res, None, self.kind, self.domain, self.entry_title, self.types, set(self.typed), self.steps, why)
        done = [wire.FIELD_NAMES[self.types[i]] for i in sorted(self.typed)]
        left = [wire.FIELD_NAMES[t] for i, t in enumerate(self.types) if t and i not in self.typed]
        self.dev.out("[device] fill %s: typed %s; not typed %s" % (why, ", ".join(done) or "-",
                                                                 ", ".join(left) or "-"))

    def end(self):
        if self.dev._active is self:
            self._finish("ended")
            self.dev._active = None
            np = wire.FIELD_TYPES["new_password"]
            if self.kind == wire.KINDS["change_password"] and any(self.types[i] == np for i in self.typed):
                self.new_password_pending = True              # the device asks its owner now
                ok = self.dev._ask(["NEW PASSWORD", "site: " + self.domain, "entry: " + self.entry_title,
                                    "did the site accept it?"])
                self.dev._log("pw_saved" if ok else "pw_kept", None, self.kind, self.domain, self.entry_title,
                              [], set(), 0, "site accepted it" if ok else "site did not take it")
                self.dev.out("[device] %s" % ("new password saved" if ok else "old password kept"))
        return getattr(self, "new_password_pending", False)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.end()


class MockDevice:
    def __init__(self, vault=None, approve="ask", pick=None, out=print, typing_s=0.0,
                 fill_timeout_s=FILL_TIMEOUT_S):
        """approve: "ask" (terminal y/n), True / False, or callable(screen_lines) -> bool.
        pick: callable(list of titles) -> index when several entries match (default: ask / first)."""
        self.vault_path = vault or DEFAULT_VAULT
        self._vault = load_vault(self.vault_path)    # private: values never leave the mock
        self.approve, self.pick, self.out = approve, pick, out
        self.typing_s, self.fill_timeout_s = typing_s, fill_timeout_s
        self._active = None
        self._next_id = 1
        self._locked = False
        self._paired = False              # encrypted session open
        self._pair_known = False          # the device keeps this computer's pair key (v5)
        self._audit = []                  # the same records the device keeps (newest 64)
        self.pin_off = None               # tests: True / False like GET_INFO bit 13; None = firmware does not say
        self.host_status_last = None     # the last HOST_STATUS (tests)
        self.clock_offset_s = 0.0        # device clock - host clock; None = never set
        self._clock_used_s = 0.0
        self._settings = {"mode": "strict", "autolock_s": 120, "sleep_s": 300, "tz_min": 0,
                          "full_refresh": "rare", "leds": True, "idle_s": 300,
                          "usb_lock": True, "host_info": True, "list_order": "added", "theme": "light",
                          "host_text": False}

    def _log(self, result, reason, kind, domain, title, types, done, step, note):
        if self._locked:
            return                                  # like the device: nothing is logged while locked
        no = self._audit[-1]["no"] + 1 if self._audit else 1
        self._audit.append({"no": no, "time": int(time.time()), "result": result, "reason": reason,
                            "kind": wire.KIND_NAMES.get(kind), "step": step,
                            "types": [wire.FIELD_NAMES.get(t, "other") for t in types],
                            "done": [wire.FIELD_NAMES.get(types[i], "other") for i in sorted(done)],
                            "domain": domain, "title": title, "note": note})
        del self._audit[:-64]

    def audit(self, after=0):
        """Like Device.audit."""
        return [dict(r) for r in self._audit if r["no"] > after]

    @classmethod
    def open(cls, *args, **kw):
        return cls(*args, **kw)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    ENTRY_TYPES = {"password": wire.ENTRY_PASSWORD, "totp": wire.ENTRY_TOTP, "note": wire.ENTRY_NOTE,
                   "identity": wire.ENTRY_IDENTITY, "card": wire.ENTRY_CARD}

    def entries(self):
        """Like Device.entries(): [(id, type, flags, title)] — titles only, never values."""
        return [(i + 1, self.ENTRY_TYPES.get(e.get("type"), 0), 0, e.get("title", ""))
                for i, e in enumerate(self._vault) if e is not None]

    def _value_len(self, ix, ftype):
        """Length of the value the device would type (for the chunk count only; never the value)."""
        e = self._vault[ix]
        name = wire.FIELD_NAMES.get(ftype)
        if ftype == wire.FIELD_TYPES["totp"]:
            return int((e.get("totp") or {}).get("digits", 6))
        if ftype == wire.FIELD_TYPES["new_password"]:
            return 16
        if e.get("type") == "identity":
            return len(e.get(name) or "")
        if e.get("type") == "card":
            return {"cc_number": len(e.get("number") or ""), "cc_name": len(e.get("holder") or ""),
                    "cc_exp_month": 2, "cc_exp_year": 2, "cc_exp_year4": 4}.get(name, 5)
        return len(e.get("password") or "")

    def settings(self):
        """Like Device.settings."""
        return dict(self._settings)

    def set_setting(self, name, value, on_pending=None):
        """Like Device.set_setting: validated like the device, asks in the terminal."""
        wire.encode_setting(name, value)
        if on_pending:
            on_pending()
        if not self._ask(["CHANGE SETTING?", name, "%s -> %s" % (self._settings.get(name), value)]):
            raise LinkError("refused on the device (or timed out)", wire.DENIED)
        self._settings[name] = value
        return self.settings()

    def _entry(self, eid):
        if not 1 <= eid <= len(self._vault) or self._vault[eid - 1] is None:
            raise LinkError(wire.STATUS[10], 10)
        return self._vault[eid - 1]

    def get(self, eid):
        """Like Device.get: (type, flags, {tag: bytes}) public fields only."""
        if self._locked:
            raise LinkError(wire.STATUS[8], 8)
        e = self._entry(eid)
        f = {1: e.get("title", "").encode()}
        for key, tag in (("user", 2), ("url", 4)):
            if e.get(key):
                f[tag] = e[key].encode()
        if e.get("expires"):
            f[wire.TAG_EXPIRES] = wire.encode_expires(e["expires"])
        if e.get("type") == "card":                      # holder, expiry, last 4 — never the number
            if e.get("holder"):                          # the expiry is only typed
                f[wire.CARD_TAGS["holder"]] = e["holder"].encode()
            if e.get("number"):
                f[wire.TAG_CARD_LAST4] = e["number"][-4:].encode()
        if e.get("type") == "identity":
            for key, tag in wire.IDENTITY_TAGS.items():
                if key == "profile":
                    f[tag] = bytes([{"personal": 1, "work": 2}.get(e.get("profile"), 0)])
                elif key not in ("birth_date", "id_number") and e.get(key):
                    f[tag] = e[key].encode()
        flags = (1 if e.get("password") else 0) | (2 if e.get("totp") else 0) | (4 if e.get("user") else 0) \
            | (8 if e.get("url") else 0)
        return self.ENTRY_TYPES.get(e.get("type"), 0), flags, f

    def delete(self, eid, on_pending=None):
        """Like Device.delete: asks, then removes the entry (ids of the others stay)."""
        if self._locked:
            raise LinkError(wire.STATUS[8], 8)
        e = self._entry(eid)
        if on_pending:
            on_pending()
        if not self._ask(["DELETE ENTRY?", e.get("title", ""), "cannot be undone"]):
            raise LinkError("refused on the device (or timed out)", wire.DENIED)
        self._vault[eid - 1] = None
        return eid

    def lock(self):
        """Like Device.lock: the mock vault locks (fill_begin / get answer 'vault locked')."""
        self._locked = True
        self._paired = False
        if self._active:
            self._active.end()

    def unlock(self):
        """Mock only: the owner unlocked the device again."""
        self._locked = False

    @property
    def vault(self):
        """Deprecated (use entries()): types and titles only — values stay private."""
        return [{"type": e.get("type"), "title": e.get("title")} for e in self._vault if e is not None]

    def info(self):
        return {"protocol": wire.PROTO, "firmware": "mock", "name": "InkVault mock device",
                "uid": "MOCK", "rtc_set": True, "vault": True, "unlocked": not self._locked,
                "drive_present": False, "drive_writable": False, "session": False,
                "fill_active": self._active is not None and not self._active.ended,
                "paired": self._paired, "secure_required": self._paired or self._pair_known,
                "pin_off": self.pin_off,
                "caps": {"secure_link": True, "flow_grant": True, "new_password": True, "audit": True,
                         "expiry": True, "host_status": True},
                "mock": True}

    # -- host status -------------------------------------------------------------------

    def host_status(self, cpu_pct, ram_pct, codes=()):
        """Like Device.host_status: validated like the device; keeps the last packet in host_status_last."""
        payload = wire.encode_host_status(cpu_pct, ram_pct, codes)
        if self._locked:
            raise LinkError(wire.STATUS[8], 8)
        if not self._settings.get("host_info", True):
            raise LinkError(wire.STATUS[4], wire.DENIED)
        self.host_status_last = {"cpu": payload[1], "ram": payload[2],
                                 "codes": [(payload[4 + 3 * i], struct.unpack("<H", payload[5 + 3 * i:7 + 3 * i])[0])
                                           for i in range(payload[3])]}

    def host_page(self, gauges=(), note=None, clear_note=False):
        """Like Device.host_page: encrypted link, unlocked, host info and pc text on; keeps it in host_page_last."""
        payload = wire.encode_host_page(gauges, note, clear_note)
        if not self._paired:
            raise LinkError(wire.STATUS[17], 17)
        if self._locked:
            raise LinkError(wire.STATUS[8], 8)
        if not (self._settings.get("host_info", True) and self._settings.get("host_text", False)):
            raise LinkError(wire.STATUS[4], wire.DENIED)
        last = getattr(self, "host_page_last", None) or {"note": ""}
        self.host_page_last = {"gauges": [(str(l)[:8], None if p is None else int(round(p)), str(t or "")[:8])
                                          for l, p, t in gauges],
                               "note": "" if clear_note else (last["note"] if note is None else str(note)[:96]),
                               "bytes": len(payload)}

    # -- clock ----------------------------------------------------------------------
    CLOCK_FREE_BUDGET_S = 300.0     # free corrections in total since boot / last confirmed change

    def get_time(self):
        """Like Device.get_time: unix seconds (float) or None when never set."""
        return None if self.clock_offset_s is None else time.time() + self.clock_offset_s

    def sync_time(self, on_pending=None, threshold_s=2.0):
        """Like Device.sync_time: same return dict and the same confirm rule (> 300 s, or the free
        budget used up). Tests set mock.clock_offset_s (None = never set) to simulate drift."""
        off = self.clock_offset_s
        if off is not None and abs(off) <= threshold_s:
            return {"offset_s": off, "applied": False, "confirmed": False}
        confirmed = False
        if off is not None and (abs(off) > 300 or self._clock_used_s + abs(off) > self.CLOCK_FREE_BUDGET_S):
            if on_pending:
                on_pending()
            if not self._ask(["SET CLOCK?", "change by %+d s" % round(-off)]):
                raise LinkError("refused on the device (or timed out)", wire.DENIED)
            confirmed, self._clock_used_s = True, 0.0
        elif off is not None:
            self._clock_used_s += abs(off)
        self.clock_offset_s = 0.0
        return {"offset_s": off, "applied": True, "confirmed": confirmed}

    def pair(self, show_sas=print, timeout=70.0):
        """Like Device.pair: shows a code, asks in the terminal; afterwards info()['paired'] is True."""
        import secrets
        code = "%06d" % secrets.randbelow(1000000)
        show_sas(code)
        if not self._ask(["PAIR COMPUTER?", "code: %s %s" % (code[:3], code[3:])]):
            raise LinkError("pairing refused on the device (or timed out)", wire.DENIED)
        self._paired = True
        self._pair_known = True
        return True

    @property
    def paired(self):
        return self._paired

    def check_device(self):
        """Like Device.check_device: the mock is "verified" once paired (with its fingerprint code), "unknown" before."""
        if self._pair_known:
            return {"state": "verified", "code": "7K3Q-9XAB"}
        return {"state": "unknown"}

    def resume(self):
        """Like Device.resume: reopens the encrypted link after an unlock without a code."""
        if self._paired:
            return True
        if not self._pair_known:
            return False
        if self._locked:
            raise LinkError("resume: %s" % wire.STATUS[8], 8)
        self._paired = True
        return True

    def forget_pairs(self):
        """Mock only: the owner chose "forget computers" on the device."""
        self._pair_known = self._paired = False

    def cancel(self):
        if self._active:
            self._active.end()

    # -- the device screen in the terminal -------------------------------------

    def _screen(self, lines):
        self.out("+------------------------------+")
        for ln in lines:
            self.out("| %-28s |" % ln[:28])
        self.out("+------------------------------+")

    def _ask(self, lines):
        self._screen(lines + ["hold B4: allow   B1: deny"])
        if callable(self.approve):
            return bool(self.approve(lines))
        if self.approve == "ask":
            try:
                return input("[mock device] allow? [y/N] ").strip().lower() in ("y", "yes")
            except EOFError:
                return False
        return bool(self.approve)

    def _choose(self, cands):
        if len(cands) == 1:
            return cands[0]
        titles = [c.get("title", "?") for c in cands]
        if self.pick:
            return cands[self.pick(titles)]
        if self.approve == "ask":
            for i, t in enumerate(titles):
                self.out("  %d: %s" % (i + 1, t))
            try:
                i = int(input("[mock device] which entry? [1] ") or 1) - 1
                return cands[max(0, min(i, len(cands) - 1))]
            except (EOFError, ValueError):
                return cands[0]
        return cands[0]

    def add_totp(self, uri, bind, on_pending=None):
        """Like Device.add_totp: the mock vault gets a TOTP entry bound to `bind` (never echoed)."""
        b = wire.check_bind(bind)
        title, account, fields = otpauth.parse(uri)
        if on_pending:
            on_pending()
        if not self._ask(["ADD ENTRY?", title, "totp", "bound to:", "  " + b[:24]]):
            raise Refused(wire.REASON_USER)
        f = dict(fields)
        self._vault.append({"type": "totp", "title": title, "user": account,
                            "url": b if b.startswith("app:") else "https://" + b,
                            "totp": {"secret": base64.b32encode(f[otpauth.T_TOTP_SECRET]).decode(),
                                     "digits": f[otpauth.T_TOTP_DIGITS][0],
                                     "period": struct.unpack("<H", f[otpauth.T_TOTP_PERIOD])[0]}})
        return len(self._vault)

    # -- FILL ------------------------------------------------------------------

    def fill_begin(self, plan, on_pending=None, flow=None):
        req = wire.plan_to_request(plan)
        steps_ttl = wire.check_flow(flow, req) if flow else None
        if self._locked:
            raise LinkError(wire.STATUS[8], 8)
        if self._active:
            self._active.end()
        d = policy.decide(req, [e for e in self._vault if e is not None])
        site = req["domain"]
        if d.action == "block":
            self._log("blocked", wire.REASON_PHISHING, req["kind"], site, d.looks_like_title or req["looks_like"] or "",
                      req["types"], set(), 0, "looks like another site")
            self._screen(["BLOCKED", "looks like:", "  " + (d.looks_like_title or req["looks_like"] or "?"),
                          "site:", "  " + site, "nothing was typed"])
            raise Refused(wire.REASON_PHISHING)
        if d.action == "refuse":
            self._log("no_entry", wire.REASON_NO_ENTRY, req["kind"], site, "", req["types"], set(), 0,
                      "no entry for this site")
            self._screen(["NO ENTRY", "for " + site, "nothing was typed"])
            raise Refused(wire.REASON_NO_ENTRY)
        if on_pending:
            on_pending()
        entry = self._choose(d._entries)
        names = [wire.FIELD_NAMES[t].replace("_", " ") for t in req["types"] if t]
        if req["kind"] == wire.KINDS["card_form"]:
            if not wire.card_screen_fits(site):
                self._log("refused", wire.REASON_SHOP_TOO_LONG, req["kind"], site, "", req["types"], set(), 0,
                          "cannot show the shop")
                raise Refused(wire.REASON_SHOP_TOO_LONG)
            lines = ["CARD REQUEST", "shop: " + site, "card: " + entry.get("title", "?"),
                     "     **** " + (entry.get("number") or "")[-4:], "you type the CVV"]
        elif req["kind"] == wire.KINDS["identity_form"]:
            lines = ["FILL FORM", "site: " + site, "profile: " + entry.get("profile", "?")]
        else:
            lines = ["FILL REQUEST", "site: " + site, "entry: " + entry.get("title", "?")]
        lines += ["fields: " + ", ".join(names)]
        if steps_ttl:
            lines[0] = "SIGN IN"
            lines += ["up to %d pages, %d s" % steps_ttl]
        if not self._ask(lines):
            self._log("refused", wire.REASON_USER, req["kind"], site, "", req["types"], set(), 0, "refused on the device")
            raise Refused(wire.REASON_USER)
        fs = MockFillSession(self, self._next_id, entry, req, plan)
        fs.flow = steps_ttl
        self._next_id = self._next_id % 255 + 1
        self._active = fs
        return fs
