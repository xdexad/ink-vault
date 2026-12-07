"""MockDevice that also "types": the device side of the headless end-to-end test.

`MockDevice` (from the link library) applies the device policy and asks for approval,
but by design never produces values. For an end-to-end check the harness needs the keystrokes
the board would send, so this subclass resolves each typed field from the *synthetic* demo vault
(read by the harness itself, not through the mock) and sends the characters to a keyboard sink —
the virtual browser here, the HID capture on the uConsole with the real board.

Values are synthetic demo data, but they are still never printed: reports show lengths only.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import string
import struct
import time

from inkvault_agent.link import MockDevice, wire

KEYS = {0: "", 1: "\t", 2: "\n"}


def load_vault(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data["entries"] if isinstance(data, dict) else data


def totp(cfg, at=None):
    """RFC 6238 code for a demo vault TOTP block {secret, digits, period, algorithm}."""
    secret = cfg["secret"].replace(" ", "").upper()
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    period = int(cfg.get("period", 30))
    counter = int((time.time() if at is None else at) // period)
    algo = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}[
        cfg.get("algorithm", "SHA1").upper()]
    mac = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** int(cfg.get("digits", 6)))
    return str(code).zfill(int(cfg.get("digits", 6)))


def totp_window(cfg, steps=1, now=None):
    """Codes valid now +- steps (for comparing a code typed a moment ago); now = unix time (default: this
    computer's clock, the board harness passes the device's own RTC time)."""
    period = int(cfg.get("period", 30))
    now = time.time() if now is None else now
    return {totp(cfg, now + k * period) for k in range(-steps, steps + 1)}


def value_for(entry, ftype, kind):
    """What the device types for one field type from one entry (None = nothing)."""
    name = wire.FIELD_NAMES[ftype]
    if entry.get("type") == "identity":
        if name == "full_name" and not entry.get("full_name"):
            return " ".join(x for x in (entry.get("given_name"), entry.get("family_name")) if x) or None
        return entry.get(name) or None
    if name in ("username", "email"):
        return entry.get("user") or None
    if name in ("password", "current_password"):
        return entry.get("password") or None
    if name == "totp":
        return totp(entry["totp"]) if entry.get("totp") else None
    if name == "new_password":
        return None                      # new password: the mock types nothing
    if entry.get("type") == "card":      # payment card: names follow the planner's cc-* classes; CVV is never stored
        if name in ("cc_number", "card_number"):
            return entry.get("number") or None
        if name in ("cc_exp", "card_expiry"):
            return entry.get("expiry") or None
        if name in ("cc_exp_month", "cc_exp_year", "cc_exp_year4") and entry.get("expiry"):
            mm, _, yy = entry["expiry"].partition("/")          # "MM/YY" -> "MM" / "YY" / "20YY"
            return {"cc_exp_month": mm, "cc_exp_year": yy[-2:], "cc_exp_year4": "20" + yy[-2:]}[name]
        if name in ("cc_name", "card_holder"):
            return entry.get("holder") or None
    return None


def secrets_of(entries):
    """Every secret string of the vault (for leak checks of logs and output)."""
    out = set()
    for e in entries:
        for k in ("password", "number"):    # the full card number counts as a secret in logs
            if e.get(k):
                out.add(e[k])
        if isinstance(e.get("totp"), dict) and e["totp"].get("secret"):
            out.add(e["totp"]["secret"])
    return out


class KeyboardMockDevice(MockDevice):
    """MockDevice + keystrokes into `keyboard(text)`.

    keyboard: callable receiving the characters of one field incl. the Tab / Enter after it.
    approve / pick / out: as MockDevice (approve=True in tests, a callable to watch the screen).
    """

    def __init__(self, keyboard, vault=None, **kw):
        super().__init__(vault=vault, **kw)
        self.keyboard = keyboard
        self.entries = load_vault(self.vault_path)
        self.typed_log = []            # (field type name, length, after) — never the value

    def fill_begin(self, plan, on_pending=None, flow=None):
        """flow: the flow grant (one confirmation per sign-in), passed to MockDevice unchanged."""
        session = super().fill_begin(plan, on_pending, flow=flow) if flow else super().fill_begin(plan, on_pending)
        req = wire.plan_to_request(plan)
        entry = next((e for e in self.entries if e.get("title") == session.entry_title), None)
        orig = session.type_field
        dev = self
        chunk = getattr(wire, "CHUNK", 0)
        secret_types = getattr(wire, "SECRET_TYPES", frozenset())

        def type_field(index, after=None, watch=None):
            """Keys go to the keyboard the way the board sends them: a secret value in chunks of
            wire.CHUNK, and the host's watch() is asked before every next chunk (guarded typing)."""
            if isinstance(index, str):
                index = session.index_of(index)
            t = req["types"][index]
            a = req["after"][index] if after is None else wire.AFTER[after]
            v = value_for(entry, t, req["kind"]) if entry is not None else None
            if v is None and wire.FIELD_NAMES[t] == "new_password":
                # the device generates ONE new password per fill and types it into every new-password field
                if not hasattr(session, "_qa_new_pw"):
                    session._qa_new_pw = "".join(secrets.choice(string.ascii_letters + string.digits)
                                                 for _ in range(16))
                v = session._qa_new_pw
            parts = [v[i:i + chunk] for i in range(0, len(v), chunk)] if (v and chunk and t in secret_types) else [v or ""]
            sent = [0]

            def guarded():
                dev.keyboard(parts[sent[0]])       # the chunk the device typed before asking
                sent[0] += 1
                return watch() if watch is not None else True

            try:
                present = orig(index, after, watch=guarded if len(parts) > 1 else watch)
            except TypeError:                      # link without guarded typing
                present = orig(index, after)
            if present and v is not None:
                dev.keyboard("".join(parts[sent[0]:]) + KEYS[a])
                dev.typed_log.append((wire.FIELD_NAMES[t], len(v), a))
            return present

        session.type_field = type_field

        orig_submit = getattr(session, "submit", None)
        if orig_submit is not None:
            def submit():
                ok = orig_submit()
                if ok:
                    dev.keyboard("\n")             # Enter alone, after the verified last field
                    dev.typed_log.append(("submit", 0, 2))
                return ok
            session.submit = submit
        return session


DEFAULT_VAULT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                              "demo_vault.json"))
