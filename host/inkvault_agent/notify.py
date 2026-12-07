"""Fixed notification codes for the device's idle screen.

The device shows notifications only from a fixed list (never free text from the host or a page). The
app (inkvaultd) decides whether to send one and maps the code name to the link's wire number; the
agent only says which code a fill / sign-in result is. Codes carry no domain, title or field text.

    from inkvault_agent import notify
    code = notify.code_for(result)      # FillResult or FlowResult -> "fill_done" | ... | None
"""

# name -> short English meaning (for the app's settings page and the design of the device screen)
CODES = {
    "fill_done": "Fields filled",
    "signin_done": "Signed in",
    "action_needed": "Your turn on the computer",      # press Enter, click into the window, approve on the phone ...
    "blocked": "Blocked: look-alike site",
    "stopped": "Stopped",                               # refused by the owner, stopped by the agent, timeout
    "no_entry": "No entry for this site",
    "error": "Fill failed",
    "entry_expiring": "Password expires soon",
    "entry_expired": "Password expired",
}

_STATUS = {
    "blocked": "blocked",
    "no_entry": "no_entry",
    "refused": "stopped",
    "stopped": "stopped",
    "timeout": "stopped",
    "handover": "action_needed",
    "waiting": "action_needed",
    "not_active": "action_needed",
    "wrong_layout": "action_needed",
    "not_allowed": "stopped",
    "error": "error",
    "no_fields": None,          # nothing happened on the device: no notification
    "dry_run": None,
}


def code_for(result):
    """The notification code for a FillResult / FlowResult (duck-typed: .status, optional
    .submit_pending, .expires_days, .steps), or None when nothing should be shown."""
    status = getattr(result, "status", None)
    if status in ("done", "confirm_on_device"):
        if getattr(result, "submit_pending", False):
            return "action_needed"
        flow = hasattr(result, "steps") and hasattr(result, "grant")
        return "signin_done" if flow and any(s.kind == "signed_in" for s in result.steps) else "fill_done"
    return _STATUS.get(status, "error" if status else None)


def expiry_code_for(result):
    """Second, optional notification after a successful fill when the entry expires soon / expired."""
    from .fill import EXPIRY_SOON_DAYS
    d = getattr(result, "expires_days", None)
    if d is None or getattr(result, "status", None) not in ("done", "confirm_on_device"):
        return None
    if d < 0:
        return "entry_expired"
    return "entry_expiring" if d < EXPIRY_SOON_DAYS else None
