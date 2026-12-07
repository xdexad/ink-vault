"""Perception sources behind one interface: perceive(...) -> FieldSet.

AT-SPI is the first choice; OCR and image-only sources (camera / VLM)
plug in here with the same return type.
"""
from ..model import Field, FieldSet  # noqa: F401
from .atspi import PerceptionError


def perceive(source="auto", app_filter=None, **kw):
    """auto: AT-SPI first; OCR when no accessible window is active, or when the active window is a
    native app / terminal that shows no fields to accessibility. Card numbers in the page
    text are masked before anything else sees them."""
    from ..redact import scrub_fieldset
    return scrub_fieldset(_perceive(source, app_filter, **kw))


def _perceive(source="auto", app_filter=None, **kw):
    from . import atspi
    fs, err = None, None
    if source in ("auto", "atspi"):
        try:
            fs = atspi.perceive(app_filter=app_filter, **kw)
        except PerceptionError as e:
            err = e
        if source == "atspi":
            if err:
                raise err
            return fs
        if fs is not None and (fs.fields or fs.refusal or fs.app_kind == "browser"):
            return fs
    if source in ("auto", "ocr"):
        from . import ocr
        if ocr.available():
            return ocr.perceive(app_hint=fs.app_name if fs is not None else None)
        if source == "ocr":
            raise PerceptionError("OCR needs tesseract and grim / gnome-screenshot")
    if err:
        raise err
    if fs is not None:
        return fs
    raise PerceptionError("unknown perception source %r" % source)


def focus(fs, field_id):
    if fs.source == "atspi":
        from . import atspi
        return atspi.focus_field(fs, field_id)
    if fs.source == "ocr":
        from . import ocr
        return ocr.reverify(fs, field_id)      # cannot focus: check the prompt is still there
    raise PerceptionError("source %r cannot focus fields" % fs.source)


def field_status(fs, field_id):
    """-> (focused, domain) of a planned field right now (see atspi.field_status)."""
    if fs.source == "atspi":
        from . import atspi
        return atspi.field_status(fs, field_id)
    return True, fs.domain     # sources without a live tree cannot check


def focused_element(fs):
    """What has the focus now (role + name), for the "where did the keys go" message."""
    if fs.source == "atspi":
        from . import atspi
        try:
            return atspi.focused_element(fs)
        except Exception:                      # noqa: BLE001 - best effort, only for the message
            return None
    return None


def focus_probe(fs, field_id):
    """-> callable() -> bool: does the planned field still have the focus (cheap, for polling)."""
    if fs.source == "atspi":
        from . import atspi
        return atspi.focus_probe(fs, field_id)
    if fs.source == "ocr":
        return ocr_window_probe()
    return lambda: True


def ocr_window_probe(min_interval=0.15):
    """OCR mode cannot see which window has the keyboard. What it can see:
    the active window as far as AT-SPI knows it. Remember it when typing starts and report False as
    soon as another accessible window becomes active (a browser, a GTK dialog or notification that
    grabbed the focus) - the device then stops before the next 2-character chunk. A window that is
    invisible to AT-SPI is still not detected (documented limit). Throttled: at most one D-Bus walk
    per min_interval seconds."""
    import time
    try:
        from . import atspi
        base = atspi.active_window_key()
    except Exception:                          # noqa: BLE001 - no AT-SPI: nothing more to check
        return lambda: True
    state = {"t": 0.0, "ok": True}

    def probe():
        now = time.monotonic()
        if state["ok"] and now - state["t"] >= min_interval:
            state["t"] = now
            try:
                state["ok"] = atspi.active_window_key() == base
            except Exception:                  # noqa: BLE001 - AT-SPI gone mid-type: be careful
                state["ok"] = False
        return state["ok"]
    return probe


def typed_char_count(fs, field_id):
    """Characters in the field right after the device typed it (count only), or None when that cannot be
    read reliably: not AT-SPI, a password field (masked text), a terminal prompt, no text interface."""
    if fs.source != "atspi":
        return None
    from . import atspi
    try:
        return atspi.typed_char_count(fs, field_id)
    except Exception:                      # noqa: BLE001 - unknown is never "empty"
        return None


def field_char_count(fs, field_id):
    """How many characters the field already holds (count only); 0 where it cannot be read."""
    if fs.source == "atspi":
        from . import atspi
        return atspi.field_char_count(fs, field_id)
    return 0
