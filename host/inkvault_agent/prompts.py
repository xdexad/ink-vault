"""Prompts of terminals and native apps: which secret they ask for and which app it is bound to.

The device binds such entries to `app:<id>` instead of a web domain. The ids used here:

    app:ssh:<host>          password of an SSH login ("user@host's password:")
    app:ssh-key:<file>      passphrase of an SSH key ("Enter passphrase for key '.../id_ed25519':")
    app:openvpn             OpenVPN prompts (Auth Username / Auth Password / Private Key Password)
    app:networkmanager      NetworkManager VPN / Wi-Fi secret dialogs
    app:gpg                 GnuPG pinentry
    app:<name>              any other native app (lower case, [a-z0-9:._-])

System passwords are never filled: sudo, su, polkit / pkexec, login, passwd. The agent stops and
says so - the device must never be used to type the computer's own admin password.
"""
import re
from dataclasses import dataclass
from typing import Optional

SYSTEM_PROMPTS = [
    re.compile(r"\[sudo\]\s*password for", re.I),
    re.compile(r"^\s*sudo\b.*password", re.I),
    re.compile(r"\bsu\b.*password|password.*\bsu\b", re.I),
    re.compile(r"\bdoas\b|\brun0\b", re.I),
    re.compile(r"authentication is required", re.I),           # polkit / pkexec
    re.compile(r"\bpolkit\b|\bpkexec\b", re.I),
    re.compile(r"^\s*(current|new|retype new) (unix )?password\s*:", re.I),   # passwd
    re.compile(r"\blogin\s*:\s*$", re.I),
]


@dataclass
class Prompt:
    field_type: str            # username | password | totp
    app_id: str                # app:<id>
    label: str                 # the prompt text (no secret is ever in a prompt line)
    what: str                  # short description for messages


def _ident(s):
    s = (s or "").strip().lower()
    s = re.sub(r"[^a-z0-9._-]+", "-", s).strip("-.")
    return s[:60]


PATTERNS = [
    (re.compile(r"enter passphrase for (?:key )?['\"`]?([^'\"`:]+?)['\"`]?\s*:\s*$", re.I),
     lambda m: Prompt("password", "app:ssh-key:" + _ident(m.group(1).rsplit("/", 1)[-1]), m.group(0).strip(),
                      "SSH key passphrase")),
    (re.compile(r"([a-z0-9._-]+)@([a-z0-9.-]+)'s password\s*:\s*$", re.I),
     lambda m: Prompt("password", "app:ssh:" + _ident(m.group(2)), m.group(0).strip(), "SSH password")),
    (re.compile(r"enter auth username\s*:\s*$", re.I),
     lambda m: Prompt("username", "app:openvpn", m.group(0).strip(), "OpenVPN user name")),
    (re.compile(r"enter auth password\s*:\s*$", re.I),
     lambda m: Prompt("password", "app:openvpn", m.group(0).strip(), "OpenVPN password")),
    (re.compile(r"enter private key password\s*:\s*$", re.I),
     lambda m: Prompt("password", "app:openvpn", m.group(0).strip(), "OpenVPN key password")),
    (re.compile(r"(?:verification|authenticator|one[- ]time|otp|2fa|challenge)[^:]*code\s*:\s*$", re.I),
     lambda m: Prompt("totp", None, m.group(0).strip(), "one-time code")),
]


class SystemPrompt(Exception):
    """A system password prompt (sudo, su, polkit, login): InkVault never fills it."""


def classify_prompt(line, app_hint=None):
    """One text line (the last line of a terminal, or a dialog label) -> Prompt or None.
    Raises SystemPrompt for sudo / su / polkit / login prompts."""
    text = (line or "").strip()
    if not text or len(text) > 200:
        return None
    for rx in SYSTEM_PROMPTS:
        if rx.search(text):
            raise SystemPrompt(text[:80])
    for rx, make in PATTERNS:
        m = rx.search(text)
        if m:
            p = make(m)
            if p.app_id is None:
                p.app_id = app_id_for(app_hint) if app_hint else None
            return p
    return None


def last_prompt(lines, app_hint=None):
    """The prompt on the last non-empty line(s): a terminal waits on its last line. Lines above
    it are old output and are not looked at (they may hold anything). -> Prompt or None."""
    tail = [l for l in lines if l and l.strip()][-2:]
    for line in reversed(tail):
        p = classify_prompt(line, app_hint)
        if p:
            return p
    return None


# Desktop app name (AT-SPI application name / process) -> app id of the binding.
APP_IDS = {
    "nm-applet": "networkmanager", "nm-connection-editor": "networkmanager",
    "networkmanager": "networkmanager", "network-manager-applet": "networkmanager",
    "openvpn": "openvpn", "openvpn-gui": "openvpn", "openvpn3": "openvpn",
    "pinentry": "gpg", "pinentry-gtk-2": "gpg", "pinentry-gnome3": "gpg", "pinentry-qt": "gpg",
    "gcr-prompter": "gpg", "seahorse": "gpg",
}


def app_id_for(app_name):
    """'nm-applet' -> 'app:networkmanager'; unknown apps -> 'app:<name>'."""
    n = _ident(app_name)
    if not n:
        return None
    for k, v in APP_IDS.items():
        if n == k or n.startswith(k):
            return "app:" + v
    return "app:" + n


def is_system_app(app_name, texts=()):
    """polkit agents and similar: never filled."""
    n = (app_name or "").lower()
    if "polkit" in n or n in ("gnome-shell-polkit", "lxpolkit", "mate-polkit"):
        return True
    for t in texts:
        try:
            classify_prompt(t)
        except SystemPrompt:
            return True
    return False
