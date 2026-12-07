"""Phishing signals for the fill plan: does the page's brand fit its domain?

These are hints. The real protection is on the device: an entry only fills on the domain it
is bound to, and a page that looks like a known entry on another domain is blocked. The
agent's signals can only make the device *more* careful (risk high -> block).
"""
import re
import unicodedata

from .link.policy import registrable

# Characters often swapped into look-alike domains -> the letter they imitate.
CONFUSABLE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
                            "9": "g", "|": "l"})
CONFUSABLE_SEQ = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("ii", "u")]
# Unicode letters that look like ASCII ones (dotless i, Cyrillic and Greek look-alikes, ...).
UNICODE_CONFUSABLE = str.maketrans({
    "\u0131": "i", "\u0456": "i", "\u04cf": "l", "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0455": "s", "\u0458": "j",
    "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u03bf": "o", "\u03b1": "a", "\u03bd": "v",
    "\u0261": "g", "\u0251": "a", "\u1d0f": "o", "\u0269": "i", "\u0410": "a", "\u0412": "b",
    "\u0415": "e", "\u041a": "k", "\u041c": "m", "\u041d": "h", "\u041e": "o", "\u0420": "p",
    "\u0421": "c", "\u0422": "t", "\u0425": "x"})


def unicode_label(label):
    """xn-- label -> its Unicode form (None if it is not valid punycode)."""
    if not label.startswith("xn--"):
        return label
    try:
        return label[4:].encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return None


def slug(s):
    s = (s or "").translate(UNICODE_CONFUSABLE)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s if not unicodedata.combining(c)).lower()
    return re.sub(r"[^a-z0-9]", "", s)


def skeleton(s):
    s = slug(s).translate(CONFUSABLE)
    for a, b in CONFUSABLE_SEQ:
        s = s.replace(a, b)
    return s


def site_label(domain):
    """'login.northwind-bank.localhost' -> 'northwind-bank' (the registrable name)."""
    reg = registrable(domain or "")
    return reg.split(".")[0] if reg else ""


def visual_title(visual, known_titles):
    """The vault title the picture shows (slug equal or contained), or None."""
    v = slug(visual)
    if len(v) < 3:
        return None
    for t in known_titles:
        ts = slug(t)
        if ts and (ts == v or (len(ts) >= 4 and (ts in v or v in ts))):
            return t
    return None


def assess(fs, looks_like, known_titles=(), visual=None):
    """-> (risk 'low'|'medium'|'high', [short reasons]). fs: FieldSet. visual: the brand a vision
    model saw on the screen - it can only raise the risk, never lower it."""
    domain = fs.domain
    reasons = []
    if not domain:
        return "low", reasons
    label = site_label(domain)
    risk = "low"
    puny = label.startswith("xn--")
    if any(part.startswith("xn--") for part in domain.split(".")):
        risk = "medium"
        reasons.append("internationalised (punycode) domain %s" % domain[:40])
    brand = slug(looks_like)
    lab = slug(unicode_label(label) or label) if puny else slug(label)
    if brand and len(brand) >= 3 and lab:
        if lab == brand and puny:
            risk = "high"
            reasons.append("domain %s imitates %s with look-alike letters" % (label[:30], looks_like[:30]))
        elif lab == brand:
            pass                                  # brand fits the domain
        elif skeleton(lab) == skeleton(brand):
            risk = "high"
            reasons.append("domain %s imitates %s with look-alike letters" % (label[:30], looks_like[:30]))
        elif brand in lab:
            risk = max(risk, "medium", key=["low", "medium", "high"].index)
            reasons.append("domain %s adds words to the brand %s" % (label[:30], looks_like[:30]))
    # A page that looks like a vault entry's brand but lives elsewhere: the device blocks it
    # (looks_like vs entry title); we only explain it here.
    for title in known_titles:
        t = slug(title)
        if brand and t and (t == brand or skeleton(t) == skeleton(brand)) and t != lab:
            if risk == "low":
                risk = "medium"
            reasons.append("looks like %s but the site is %s" % (title[:30], domain[:40]))
            break
    if visual and domain:
        vt = visual_title(visual, known_titles)
        lab = slug(site_label(domain))
        if vt and slug(vt) != lab:
            if risk == "low":
                risk = "medium"
            reasons.append("the page shows %s (picture) but the site is %s" % (vt[:30], domain[:40]))
        elif looks_like and slug(visual) and slug(looks_like) and \
                slug(visual) not in slug(looks_like) and slug(looks_like) not in slug(visual):
            if risk == "low":
                risk = "medium"
            reasons.append("picture shows %s, text says %s" % (visual[:25], looks_like[:25]))
    return risk, [r[:80] for r in reasons[:4]]
