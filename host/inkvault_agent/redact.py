"""No card number in anything the agent shows, logs or hands to a model.

The agent never reads input values, but page TEXT may contain a number (an order page, a pasted
note, a terminal). Every Luhn-valid run of 12-19 digits (single spaces / dashes allowed) is masked to
"•••• 1234" in perceived page text, result messages, progress lines and app events (defense in depth).
"""
import re

# Greedy - any 0..2 separators between digits (spaces incl. NBSP / thin / narrow no-break,
# dots, slashes, dashes) and glued to words ("Card4111..."); over-masking a Luhn-valid run is harmless.
SEP = "[\\s\u00a0\u2007\u2009\u202f./-]"
RUN = re.compile(r"(?<!\d)\d(?:%s{0,2}\d){11,18}(?!\d)" % SEP)


def luhn(digits):
    s, alt = 0, False
    for c in reversed(digits):
        n = ord(c) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        s += n
        alt = not alt
    return s % 10 == 0


def _mask(m):
    """Mask Luhn-valid 12-19-digit windows inside the run. Windows start and end at group boundaries
    (digits between separators): the greedy run may have picked up another number before or after a
    card number ("Total 25 4111 1111 1111 1111"), but a run without separators is judged as a whole."""
    text = m.group(0)
    groups = [(g.start(), g.end()) for g in re.finditer(r"\d+", text)]
    out, last, gi = [], 0, 0
    while gi < len(groups):
        found = None
        for gj in range(len(groups) - 1, gi - 1, -1):        # longest window first
            d = "".join(text[x:y] for x, y in groups[gi:gj + 1])
            if 12 <= len(d) <= 19 and luhn(d):
                found = (gj, d)
                break
        if found is None:
            gi += 1
            continue
        gj, d = found
        out.append(text[last:groups[gi][0]] + "•••• " + d[-4:])
        last, gi = groups[gj][1], gj + 1
    return "".join(out) + text[last:] if out else text


def mask_pan(s):
    """Text with every Luhn-valid 12-19-digit run replaced by '•••• 1234' (other text unchanged)."""
    if not s or not isinstance(s, str) or sum(c.isdigit() for c in s) < 12:
        return s
    return RUN.sub(_mask, s)


def mask_any(v):
    """mask_pan over str / list / tuple / dict values (events, records)."""
    if isinstance(v, str):
        return mask_pan(v)
    if isinstance(v, list):
        return [mask_any(x) for x in v]
    if isinstance(v, tuple):
        return tuple(mask_any(x) for x in v)
    if isinstance(v, dict):
        return {k: mask_any(x) for k, x in v.items()}
    return v


def masked_out(out):
    """Wrap a progress callback so every line is masked."""
    if out is None:
        return lambda s: None
    if getattr(out, "_pan_masked", False):
        return out

    def w(s):
        return out(mask_pan(s))
    w._pan_masked = True
    return w


def scrub_fieldset(fs):
    """Mask card numbers in everything perception read from the page (texts, labels, titles, URL)
    before it reaches the planner, the LLM, logs or eval traces. In place; returns fs."""
    if fs is None:
        return fs
    for name in ("window_title", "page_title", "url"):
        setattr(fs, name, mask_pan(getattr(fs, name)))
    for name in ("headings", "texts", "alerts", "buttons", "warnings"):
        setattr(fs, name, [mask_pan(x) for x in getattr(fs, name)])
    for f in fs.fields:
        for name in ("name", "label", "placeholder", "description", "heading", "near_text"):
            setattr(f, name, mask_pan(getattr(f, name)))
    return fs
