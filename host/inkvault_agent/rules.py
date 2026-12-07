"""Deterministic field typing: what the rules can decide, the LLM never has to.

Labels are matched (English) after lower-casing and removing accents. Each decision carries a
confidence; anything the rules cannot decide stays `None` for the LLM.
"""
import re
import unicodedata

# ---------------------------------------------------------------------------------------
# keyword tables (normalised: lower case, no diacritics). Order inside IDENTITY matters:
# more specific phrases first (full name before first name).
# ---------------------------------------------------------------------------------------

TOTP_WORDS = [
    "verification code", "security code", "one-time code", "one time code", "one-time password",
    "otp", "2fa", "two-factor", "two factor", "authenticator", "authentication code", "totp",
    "6-digit", "6 digit", "login code", "sign-in code", "code", "token",
]
CURRENT_PW = ["current", "old", "existing", "previous"]
REPEAT_PW = ["repeat", "confirm", "confirmation", "again", "retype", "re-enter", "reenter", "verify"]
NEW_PW = ["new"]
USERNAME_WORDS = ["username", "user name", "user id", "userid", "login", "login name", "customer id",
                  "customer number", "client id", "account id", "account number", "member id",
                  "membership number", "nickname", "handle"]
SEARCH_WORDS = ["search", "find"]
OTHER_WORDS = ["promo code", "promotion code", "coupon", "discount code", "voucher", "gift card",
               "referral code", "captcha", "address line 2", "apartment", "suite", "apt", "unit", "flat",
               "floor", "state", "county", "province", "care of", "delivery instructions"]
# Codes the device cannot compute: sent by SMS / e-mail, or one-off recovery codes.
NOT_TOTP_WORDS = ["sms", "text message", "texted", "sent to your phone", "sent to your email",
                  "sent to your e-mail", "we sent", "we emailed", "emailed", "by email", "backup code",
                  "recovery code", "security question"]
DIGIT_WORDS = ["digit", "character", "number"]
COMPANY_WORDS = ["company", "company name", "organization", "organisation", "business",
                 "vat", "vat number", "vat id", "tax id", "registration number", "employer"]

# Payment card. Card fields are decided only on a page that has a card-number field (the
# words "expiry", "month", "security code" mean other things elsewhere). The CVV is never planned:
# the device stores no CVV; the owner types it (internal type "cc_csc", never sent).
CARD_NUMBER_WORDS = ["card number", "credit card number", "debit card number", "card no", "card num",
                     "cc number", "ccnumber", "cardnumber", "cc num", "number on the card", "long number"]
CARD_NAME_WORDS = ["name on card", "name on the card", "cardholder", "card holder", "cardholder name",
                   "cc name", "ccname", "holder name"]
CARD_CSC_WORDS = ["cvv", "cvv2", "cvc", "cvc2", "csc", "cid", "security code", "card verification",
                  "verification number", "card code", "cc csc", "3-digit", "3 digit", "three digits"]
CARD_EXP_WORDS = ["expiry", "expiration", "expires", "exp date", "exp", "valid thru", "valid through",
                  "valid until", "valid to", "mm/yy", "mm / yy", "mm yy", "cc exp", "ccexp"]
CARD_MONTH_WORDS = ["month", "mm", "exp month", "cc exp month", "expiry month", "expiration month"]
CARD_YEAR_WORDS = ["year", "yy", "yyyy", "exp year", "cc exp year", "expiry year", "expiration year"]
CARD_TYPES = ("cc_name", "cc_number", "cc_exp", "cc_exp_month", "cc_exp_year", "cc_exp_year4")

IDENTITY = [
    ("full_name", ["full name", "your name", "name and surname", "first and last name",
                   "cardholder name", "name on card", "recipient name", "contact name"]),
    ("given_name", ["first name", "given name", "forename", "first"]),
    ("family_name", ["last name", "surname", "family name", "second name", "last"]),
    ("birth_date", ["date of birth", "birth date", "birthday", "dob"]),
    ("id_number", ["id number", "identity card", "passport number", "national id",
                   "national insurance number", "social security number", "ssn"]),
    ("email", ["e-mail", "email", "e mail", "email address", "mail address"]),
    ("postal_code", ["postal code", "post code", "postcode", "zip code", "zip", "postal"]),
    ("street", ["street address", "address line 1", "address line", "street", "address",
                "house number", "building"]),
    ("city", ["city", "town", "town/city", "locality", "suburb"]),
    ("country", ["country", "country/region", "nation"]),
    ("phone", ["phone", "phone number", "telephone", "mobile", "mobile number", "cell", "tel"]),
    ("full_name", ["name"]),   # a lone "Name" is the full name
]

GENERIC_TITLE_WORDS = {
    "sign in", "signin", "log in", "login", "sign up", "register", "verification", "verify",
    "two-step verification", "account", "accounts", "dashboard", "checkout", "business checkout",
    "cart", "settings", "security", "change password", "password", "home", "welcome",
    "order confirmed", "mozilla firefox", "chromium", "google chrome",
}


def norm(s):
    s = unicodedata.normalize("NFKD", s or "")
    s = "".join(c for c in s if not unicodedata.combining(c))
    s = s.lower()
    s = re.sub(r"[_*:]+", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def has_word(text, words):
    """True if any keyword occurs in text as a whole word / phrase."""
    for w in words:
        if re.search(r"(?<![a-z0-9])" + re.escape(w) + r"(?![a-z0-9])", text):
            return True
    return False


def field_text(f):
    """Everything that names the field (never its value)."""
    parts = [f.label, f.name, f.placeholder, f.description, f.html_id.replace("-", " ")]
    return norm(" | ".join(p for p in parts if p))


# ---------------------------------------------------------------------------------------

class Guess:
    __slots__ = ("type", "confidence", "why")

    def __init__(self, type_=None, confidence=0.0, why=""):
        self.type, self.confidence, self.why = type_, confidence, why

    def __repr__(self):
        return "Guess(%r, %.2f, %r)" % (self.type, self.confidence, self.why)


SECRET_TYPES = {"password", "current_password", "new_password"}
# Single generic words: a match on only one of these is a weak guess the field classifier may correct.
WEAK_WORDS = {"first", "last", "address", "name", "tel", "cell", "building", "postal", "nation", "dob",
              "locality", "suburb", "house number"}
STRONG_EVIDENCE = {"birth_date", "id_number"}


def is_password_input(f):
    """The input itself says it is a password (role / input type) - labels do not count."""
    return f.role == "password" or (f.input_type or "").lower() == "password"


def classify_passwords(pw_fields):
    """Password fields of one page -> types (login, change password, sign-up)."""
    texts = [field_text(f) for f in pw_fields]
    if len(pw_fields) == 1:
        t = texts[0]
        if has_word(t, NEW_PW) and not has_word(t, CURRENT_PW):
            return [Guess("new_password", 0.8, "single new-password field")]
        if has_word(t, CURRENT_PW):
            return [Guess("current_password", 0.8, "current-password label")]
        return [Guess("password", 0.97, "password field")]
    out = []
    for t in texts:
        if has_word(t, REPEAT_PW):
            out.append(Guess("new_password", 0.9, "repeat-password label"))
        elif has_word(t, CURRENT_PW):
            out.append(Guess("current_password", 0.92, "current-password label"))
        elif has_word(t, NEW_PW):
            out.append(Guess("new_password", 0.92, "new-password label"))
        else:
            out.append(None)
    # positional fallback: 3 fields = current, new, repeat; 2 fields = new, repeat
    if len(out) == 3:
        default = ["current_password", "new_password", "new_password"]
    else:
        default = ["current_password"] + ["new_password"] * (len(out) - 1) \
            if any(g and g.type == "new_password" for g in out) else ["new_password"] * len(out)
    return [g or Guess(default[i], 0.6, "password position") for i, g in enumerate(out)]


def classify_text(f):
    """A non-password field on its own."""
    t = field_text(f)
    itype = (f.input_type or "").lower()
    if has_word(t, SEARCH_WORDS) or itype == "search":
        return Guess("other", 0.9, "search box")
    if itype == "email":
        return Guess("email", 0.95, "input type email")
    if itype == "tel":
        return Guess("phone", 0.9, "input type tel")
    if has_word(t, OTHER_WORDS):
        return Guess("other", 0.9, "promo/coupon/captcha field")
    if has_word(t, COMPANY_WORDS):
        return Guess("other", 0.85, "company field")
    if has_word(t, USERNAME_WORDS):
        return Guess("username", 0.9, "username label")
    for ftype, words in IDENTITY:
        if has_word(t, words):
            weak = not has_word(t, [w for w in words if w not in WEAK_WORDS])
            if ftype in STRONG_EVIDENCE and len((f.label or f.name or f.placeholder).split()) > 4:
                # birth date / ID number only when the label is just that, not a sentence
                return Guess("other", 0.8, "long label mentions %s" % ftype)
            return Guess(ftype, 0.65 if weak else 0.85, "label %s%s" % (ftype, " (one generic word)" if weak else ""))
    if has_word(t, TOTP_WORDS):
        if has_word(t, NOT_TOTP_WORDS):
            return Guess("other", 0.9, "code sent by SMS/e-mail or a recovery code")
        return Guess("totp", 0.85, "one-time code label")
    if itype == "date":
        return Guess("birth_date", 0.5, "date input")
    return Guess(None, 0.0, "unknown label")


def is_card_number(f):
    return not is_password_input(f) and has_word(field_text(f), CARD_NUMBER_WORDS)


def classify_card(f):
    """A field on a page that has a card-number field -> card Guess, or None (not a card field)."""
    t = field_text(f)
    if is_password_input(f):
        return Guess("cc_csc", 0.9, "masked box on a card form (security code)") \
            if has_word(t, CARD_CSC_WORDS) or not t else None
    if has_word(t, CARD_CSC_WORDS):
        return Guess("cc_csc", 0.95, "card security code: the owner types it")
    if has_word(t, CARD_NUMBER_WORDS):
        return Guess("cc_number", 0.95, "card number label")
    if has_word(t, CARD_NAME_WORDS):
        return Guess("cc_name", 0.9, "name on the card")
    month, year = has_word(t, CARD_MONTH_WORDS), has_word(t, CARD_YEAR_WORDS)
    if has_word(t, ["mm/yy", "mm / yy", "mm yy", "mm/yyyy"]) or (month and year):
        return Guess("cc_exp", 0.9, "card expiry MM/YY")
    if month and not year:
        return Guess("cc_exp_month", 0.85, "card expiry month")
    if year and not month:
        four = has_word(t, ["yyyy"]) or "yyyy" in (f.placeholder or "").lower()
        return Guess("cc_exp_year4" if four else "cc_exp_year", 0.85, "card expiry year")
    if has_word(t, CARD_EXP_WORDS):
        return Guess("cc_exp", 0.85, "card expiry")
    return None


def classify(fieldset):
    """FieldSet -> list of Guess (same order as fieldset.fields)."""
    fields = fieldset.fields
    if any(is_card_number(f) for f in fields):
        cards = [classify_card(f) for f in fields]
        if any(cards):
            rest = FieldSetView(fieldset, [f for f, c in zip(fields, cards) if c is None])
            others = iter(classify(rest)) if rest.fields else iter(())
            return [c if c is not None else next(others) for c in cards]
    guesses = [None] * len(fields)
    pw_idx = [i for i, f in enumerate(fields) if is_password_input(f)]
    for i, g in zip(pw_idx, classify_passwords([fields[i] for i in pw_idx]) if pw_idx else []):
        guesses[i] = g
    for i, f in enumerate(fields):
        if guesses[i] is None:
            guesses[i] = classify_text(f)
            if f.role == "textarea" and guesses[i].type != "street":
                # a comment / chat / message box never receives a secret or an identity value
                guesses[i] = Guess("other", 0.95, "multi-line text box")
    # A login: the text field right before the first password is the user name.
    if pw_idx and all(guesses[i].type in ("password", "current_password") for i in pw_idx):
        first = pw_idx[0]
        before = [i for i in range(first) if guesses[i].type not in ("other",)]
        if before:
            j = before[-1]
            if guesses[j].type in (None, "full_name", "given_name", "totp") or guesses[j].confidence < 0.9:
                guesses[j] = Guess("email" if fields[j].input_type == "email" else "username", 0.9,
                                   "text field before the password")
    page_text = norm(" ".join(fieldset.headings + fieldset.texts[:12]))
    sms_page = has_word(page_text, NOT_TOTP_WORDS) and not has_word(page_text, ["authenticator", "authenticator app"])
    # A code split into one box per digit: the device types the whole code into the first box
    # (the page moves the focus on by itself); the other boxes are left out of the plan.
    run = _digit_box_run(fields, guesses)
    if run and has_word(page_text, TOTP_WORDS):
        for k, i in enumerate(run):
            guesses[i] = Guess("totp", 0.85, "first box of a split code") if k == 0 else \
                Guess("other", 0.9, "later box of a split code")
    # A one-time-code page: a single unknown short field next to "code" text in the page.
    if len(fields) == 1 and guesses[0].type is None and has_word(page_text, TOTP_WORDS) and \
            not has_word(field_text(fields[0]), ["password", "passphrase", "pin", "answer", "question", "word"]):
        guesses[0] = Guess("totp", 0.8, "only field on a code page")
    if sms_page:
        for i, g in enumerate(guesses):
            if g.type == "totp":
                guesses[i] = Guess("other", 0.9, "the page sends the code by SMS/e-mail")
    return guesses


class FieldSetView:
    """The same page with only some of its fields (the non-card part of a card page)."""

    def __init__(self, fs, fields):
        self.__dict__.update(fs.__dict__)
        self.fields = fields


def _digit_box_run(fields, guesses):
    """Indices of 4..8 consecutive single-character code boxes, or None."""
    best, cur = None, []
    for i, f in enumerate(fields):
        t = field_text(f)
        small = f.bbox is not None and len(f.bbox) == 4 and 0 < f.bbox[2] <= 80
        boxy = f.role == "text" and (small or has_word(t, DIGIT_WORDS) or not t) \
            and guesses[i].type in (None, "totp", "other")
        if boxy:
            cur.append(i)
            if 4 <= len(cur) <= 8:
                best = list(cur)
        else:
            cur = []
    return best


def page_kind(types):
    ts = [t for t in types if t and t not in ("other", "cc_csc")]
    if not ts:
        return "unknown"
    if all(t in CARD_TYPES for t in ts):
        return "card_form"
    if "new_password" in ts:
        return "change_password"
    if all(t == "totp" for t in ts):
        return "totp"
    if any(t in ("password", "current_password") for t in ts):
        return "login"
    ident = [t for t in ts if t not in ("username", "password", "totp")]
    if len(ident) >= 2:
        return "identity_form"
    if ts == ["username"] or ts == ["email"]:
        return "login"   # two-step login: user name first, password on the next page
    return "unknown"


def profile_for(fieldset):
    """identity forms: work profile for company checkouts, personal otherwise."""
    words = [field_text(f) for f in fieldset.fields] + [norm(t) for t in fieldset.headings]
    return "work" if any(has_word(w, COMPANY_WORDS) for w in words) else "personal"


def brand_from_title(title, domain=None):
    """'Sign in · Northwind Bank' -> 'Northwind Bank'. None if only generic words."""
    if not title:
        return None
    parts = [p.strip() for p in re.split(r"\s+[·|—–-]\s+|\s*[|·]\s*", title) if p.strip()]
    for p in reversed(parts):
        n = norm(p)
        if n in GENERIC_TITLE_WORDS or len(p) > 40:
            continue
        if has_word(n, ["enter", "choose", "verify", "confirm", "password", "code", "sign in", "log in",
                        "step", "check your"]):
            continue                       # a step title ("Enter your password"), not a brand
        return p
    return None
