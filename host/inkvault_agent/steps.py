"""Step kinds of multi-step sign-in pages: what does this page want from the owner?

English rules on headings, texts, alerts, buttons and the field types the rules found. Pages that
must never be automated (CAPTCHA, consent, push approval, SMS/e-mail codes, security questions,
passkeys, payment) are recognised BEFORE the field rules, so a "code" or "answer" box on them can
never turn into something the device types.
"""
from . import rules
from .rules import has_word, norm

# kind -> what the flow does with it
FILL_KINDS = {"identifier", "password", "credentials", "totp"}
WAIT_KINDS = {"trust_device", "account_picker", "method_choice", "push_wait", "interstitial", "sso_choice"}
STOP_KINDS = {"captcha", "consent", "sms_code", "email_code", "security_question", "passkey", "error",
              "payment", "qr_login", "unknown"}
ALL_KINDS = FILL_KINDS | WAIT_KINDS | STOP_KINDS | {"password_expired", "signed_in"}

PHRASES = {
    "qr_login": ["scan the qr", "scan this qr", "scan the code with", "scan this code with", "scan with your phone",
                 "scan it with your phone", "log in with qr", "login with qr", "sign in with qr", "qr code login",
                 "qr login", "use your phone to scan", "open the app and scan", "point your phone"],
    "captcha": ["captcha", "not a robot", "i am not a robot", "i'm not a robot", "verify you are human",
                "prove you are human", "are you human", "human verification"],
    "payment": ["confirm payment", "authorise payment", "authorize payment", "3-d secure", "3d secure",
                "approve the payment", "confirm the transfer", "sign the transfer",
                # bank redirect / card-issuer verification pages always stop
                "verify your payment", "verify the payment", "redirecting to your bank", "redirected to your bank",
                "redirect you to your bank", "confirm with your bank", "approve in your banking app",
                "approve it in your bank", "verified by visa", "visa secure", "mastercard securecode",
                "mastercard identity check", "identity check", "safekey", "protectbuy", "card issuer",
                "your bank wants to confirm", "payment authentication", "strong customer authentication"],
    "security_question": ["security question", "secret question", "first pet", "mother's maiden",
                          "maiden name", "name of your first", "city were you born"],
    "passkey": ["passkey", "security key", "windows hello", "touch id", "face id", "use your device"],
    "consent": ["wants to access", "would like to access", "wants to read", "wants permission",
                "allow access", "authorize this app", "authorise this app", "grant access",
                "will be able to", "permissions requested"],
    "password_expired": ["password has expired", "password expired", "expired password",
                         "must change your password", "choose a new password", "update your password"],
    "push_wait": ["approve the sign-in", "approve the sign in", "approve on your phone", "approve this sign",
                  "check your phone", "tap yes", "we sent a notification", "sent a push", "push notification",
                  "number shown", "number matching", "waiting for approval"],
    "method_choice": ["choose how", "choose a verification method", "how do you want to verify",
                      "choose a way to verify", "select a method", "verify your identity with"],
    "trust_device": ["trust this", "stay signed in", "keep me signed in", "remember this device",
                     "remember this browser", "don't ask again", "do not ask again on this"],
    "account_picker": ["choose an account", "pick an account", "select an account", "use another account",
                       "continue as"],
    "signed_in": ["you are signed in", "you're signed in", "signed in as", "successfully signed in",
                  "signed in", "logged in", "you're in", "welcome back,", "sign out", "log out", "logout"],
    "interstitial": ["redirecting", "please wait", "signing you in", "one moment", "loading"],
    "sso_choice": ["sign in with", "log in with", "continue with", "single sign-on", "sso"],
    "error": ["incorrect", "wrong password", "invalid password", "invalid username", "not recognised",
              "not recognized", "try again", "account is locked", "account locked", "too many attempts",
              "doesn't match", "does not match", "unable to sign in", "session expired",
              "session has expired"],
}
NOT_SIGNED_IN = ["not signed in", "not logged in", "signed out", "logged out", "session expired",
                 "session has expired"]
SMS_WORDS = ["text message", "sms", "texted", "sent to your phone", "sent to your mobile"]
EMAIL_WORDS = ["sent to your email", "sent to your e-mail", "emailed", "check your email",
               "check your inbox", "magic link", "by email"]


def _page_text(fs):
    parts = list(fs.headings) + list(fs.texts[:24]) + list(fs.alerts) + list(fs.buttons) + [fs.page_title or ""]
    return norm(" | ".join(parts))


TOTP_SETUP_WORDS = ["authenticator", "two-factor", "two factor", "2fa", "two-step", "two step",
                    "authentication app", "otp app"]


def is_2fa_setup(fs):
    """The page talks about setting up an authenticator ("Scan this code with your authenticator") -
    its QR is an otpauth:// setup code, not a sign-in QR. Used by enroll only, together with the
    decoded QR really being otpauth://totp (a sign-in token never passes that check)."""
    return has_word(_page_text(fs), TOTP_SETUP_WORDS)


def step_kind(fs, guesses=None):
    """-> (kind, why). guesses: rules.classify(fs) (computed when not given)."""
    if fs.refusal:
        return "unknown", fs.refusal
    if fs.busy and not fs.fields:
        return "interstitial", "page still loading"
    text = _page_text(fs)
    alerts = norm(" | ".join(fs.alerts))
    guesses = guesses if guesses is not None else (rules.classify(fs) if fs.fields else [])
    types = [g.type for g in guesses if g.type and g.type != "other"]
    has_secret_field = any(f.role == "password" for f in fs.fields) or "totp" in types

    for kind in ("captcha", "payment", "qr_login", "security_question", "passkey", "consent"):
        if has_word(text, PHRASES[kind]):
            return kind, "page text: %s" % kind.replace("_", " ")
    # An error shown next to the form: never type again (no retries, no lock-outs).
    if alerts and has_word(alerts, PHRASES["error"]):
        return "error", "the site reports: %s" % fs.alerts[0][:80]
    if has_word(text, PHRASES["password_expired"]) and not has_secret_field:
        return "password_expired", "password expired"
    if "new_password" in types:
        return "password_expired", "change-password form"
    code_page = any(f.role in ("text", "password") for f in fs.fields) and \
        has_word(text, rules.TOTP_WORDS + ["code"])
    if code_page and has_word(text, SMS_WORDS) and not has_word(text, ["authenticator"]):
        return "sms_code", "code sent by SMS"
    if code_page and has_word(text, EMAIL_WORDS) and not has_word(text, ["authenticator"]):
        return "email_code", "code sent by e-mail"
    # A click step named in the page's heading / title wins over any box on it (a "trust this
    # browser?" page that also shows a text box is still a trust page). In the body only, these words
    # are often just a checkbox ("remember this device") next to a real code field. Push only when
    # there is nothing to type ("Check your phone" + a code box is an SMS page, handled above).
    head = norm(" | ".join(list(fs.headings[:2]) + [fs.page_title or ""]))
    for kind in ("trust_device", "account_picker", "method_choice", "push_wait"):
        if kind == "push_wait" and fs.fields:
            continue
        if has_word(head, PHRASES[kind]):
            return kind, "page heading: %s" % kind.replace("_", " ")
    if not fs.fields:
        for kind in ("push_wait", "method_choice", "trust_device", "account_picker", "signed_in",
                     "interstitial", "sso_choice"):
            if kind == "signed_in" and has_word(text, NOT_SIGNED_IN):
                continue
            if has_word(text, PHRASES[kind]):
                return kind, "page text: %s" % kind.replace("_", " ")
        if has_word(text, PHRASES["error"]):
            return "error", "the site reports an error"
        return "unknown", "no input fields and no known step"
    # Pages with fields that still want a click first (trust / picker with an optional box).
    if not types and has_word(text, PHRASES["trust_device"]):
        return "trust_device", "page text: trust device"
    if not types and has_word(text, PHRASES["method_choice"]):
        return "method_choice", "page text: choose a method"
    if "totp" in types:
        return "totp", "one-time code field"
    has_user = any(t in ("username", "email") for t in types)
    has_pw = any(t in ("password", "current_password") for t in types)
    if has_user and has_pw:
        return "credentials", "user name and password"
    if has_pw:
        return "password", "password field"
    if has_user and len(types) == 1:
        return "identifier", "user name / e-mail first"
    return "unknown", "fields of an unknown step (%s)" % (", ".join(types) or "none recognised")


def signature(fs):
    """What makes a page step distinct, also when a single-page app keeps the URL."""
    url = (fs.url or "").split("?", 1)[0].split("#", 1)[0]
    fields = tuple(sorted((f.role, f.best_label()[:40]) for f in fs.fields))
    return (fs.domain, url, fields, (fs.headings or [""])[0][:60], tuple(a[:60] for a in fs.alerts[:2]))


MESSAGES = {
    "trust_device": "%(site)s asks whether to trust this browser — choose yourself; I continue after that.",
    "account_picker": "%(site)s asks you to choose an account — click it yourself; I continue after that.",
    "method_choice": "%(site)s asks how to verify — choose yourself (an authenticator code I can type).",
    "push_wait": "%(site)s waits for you to approve the sign-in on your phone — InkVault never approves it.",
    "interstitial": "%(site)s is loading.",
    "sso_choice": "%(site)s signs in through another service — click its button yourself; I continue on the sign-in page.",
    "captcha": "CAPTCHA on %(site)s — InkVault never solves these. Do it yourself.",
    "qr_login": ("%(site)s wants a QR code scanned with a phone to sign in — InkVault never scans, forwards or "
                 "acts on sign-in QR codes. Scan it with your own phone only if you started this sign-in yourself."),
    "payment": "%(site)s asks to approve a payment — InkVault never does that.",
    "consent": "%(site)s asks you to grant access — decide yourself; InkVault never clicks consent.",
    "sms_code": "The code from %(site)s is sent by SMS — type it yourself.",
    "email_code": "The code from %(site)s is sent by e-mail — type it yourself.",
    "security_question": "%(site)s asks a security question — answer it yourself.",
    "passkey": "%(site)s wants a passkey / security key — use it yourself.",
    "error": "%(site)s reports a problem (%(why)s) — not retrying.",
    "password_expired": "The password on %(site)s has expired — use the change-password fill (its own confirmation).",
    "signed_in": "Signed in on %(site)s.",
    "unknown": "I do not recognise this step on %(site)s (%(why)s) — continue yourself.",
}


def message(kind, site, why=""):
    return MESSAGES.get(kind, "%(site)s: %(why)s") % {"site": site or "this site", "why": why}
