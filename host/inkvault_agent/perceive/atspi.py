"""Perception through the AT-SPI accessibility tree (Firefox, GTK and Qt apps).

Exact and cheap where the app exposes it: field roles, labels, HTML input types, the page URL.
Never reads the *value* of an input field.

Requirements: `python3-pyatspi` (Debian/Ubuntu). Firefox builds its accessibility tree only
when an assistive technology is announced at its start: run it with `GNOME_ACCESSIBILITY=1`
or turn on `org.gnome.desktop.interface toolkit-accessibility`. Chromium needs
`--force-renderer-accessibility`. Over ssh on a Wayland desktop set
`DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/<uid>/bus` so the session's a11y bus is found.

The walk works on a small node interface (`AtspiNode`) so it can be tested with fake trees.
"""
import re
import time

from ..model import Field, FieldSet
from ..urls import domain_of

BROWSERS = ("firefox", "chromium", "google chrome", "chrome", "epiphany", "web")
TERMINALS = ("gnome-terminal", "gnome-terminal-server", "konsole", "xterm", "alacritty", "foot",
             "kitty", "terminator", "tilix", "lxterminal", "xfce4-terminal", "qterminal", "wezterm")

FIELD_ROLES = {"entry": "text", "password text": "password", "spin button": "spin"}
TERMINAL_ROLE = "terminal"
# a multi-line "entry" becomes role "textarea" (never a secret field)
TEXT_ROLES = {"heading", "paragraph", "section", "static", "label", "caption", "list item",
              "text", "block quote", "form", "landmark", "panel", "article"}
NAMED_ROLES = {"link", "push button", "page tab", "toggle button", "check box", "radio button"}
ALERT_ROLES = {"alert", "notification", "status bar"}       # ARIA alert / status in Firefox
SKIP_SUBTREE_ROLES = {"combo box", "menu bar", "tool bar", "scroll bar", "menu", "list box"}

MAX_NODES = 4000
MAX_DEPTH = 80
MAX_TEXTS = 40
MAX_TEXT_LEN = 80
MAX_HEADINGS = 8
OBJ_CHAR = "￼"  # embedded-object placeholder in AT-SPI text


class PerceptionError(Exception):
    pass


def clean(s, limit=MAX_TEXT_LEN):
    s = re.sub(r"\s+", " ", (s or "").replace(OBJ_CHAR, " ")).strip()
    return s[:limit]


# ----------------------------------------------------------------------------------------
# Node adapter over pyatspi
# ----------------------------------------------------------------------------------------

class AtspiNode:
    """Thin wrapper around a pyatspi Accessible; every call is guarded (apps vanish)."""

    def __init__(self, acc):
        self.acc = acc

    def _try(self, fn, default):
        try:
            return fn()
        except Exception:
            return default

    def role(self):
        return self._try(lambda: self.acc.getRoleName(), "")

    def name(self):
        return self._try(lambda: self.acc.name or "", "")

    def description(self):
        return self._try(lambda: self.acc.description or "", "")

    def states(self):
        import pyatspi

        def get():
            st = self.acc.getState()
            names = {"showing": pyatspi.STATE_SHOWING, "visible": pyatspi.STATE_VISIBLE,
                     "editable": pyatspi.STATE_EDITABLE, "focusable": pyatspi.STATE_FOCUSABLE,
                     "focused": pyatspi.STATE_FOCUSED, "required": pyatspi.STATE_REQUIRED,
                     "active": pyatspi.STATE_ACTIVE, "sensitive": pyatspi.STATE_SENSITIVE,
                     "read only": pyatspi.STATE_READ_ONLY, "selected": pyatspi.STATE_SELECTED,
                     "multi line": pyatspi.STATE_MULTI_LINE, "busy": pyatspi.STATE_BUSY}
            return {n for n, s in names.items() if st.contains(s)}
        return self._try(get, set())

    def attrs(self):
        def get():
            out = {}
            for a in self.acc.getAttributes() or []:
                if ":" in a:
                    k, v = a.split(":", 1)
                    out[k] = v
            return out
        return self._try(get, {})

    def children(self):
        def get():
            return [AtspiNode(c) if c is not None else None for c in self.acc]
        return self._try(get, [])

    def text(self):
        def get():
            t = self.acc.queryText()
            return t.getText(0, min(t.characterCount, 400))
        return self._try(get, "")

    def text_tail(self, chars=2000):
        """The last characters of a Text object (a terminal's screen bottom)."""
        def get():
            t = self.acc.queryText()
            n = t.characterCount
            return t.getText(max(0, n - chars), n)
        return self._try(get, "")

    def char_count(self):
        """Number of characters in an input (the count only - the text itself is never read)."""
        return self._try(lambda: int(self.acc.queryText().characterCount), 0)

    def char_count_or_none(self):
        """Like char_count(), but None when the node has no readable text interface."""
        return self._try(lambda: int(self.acc.queryText().characterCount), None)

    def labelled_by(self):
        import pyatspi

        def get():
            out = []
            for rel in self.acc.getRelationSet():
                if rel.getRelationType() == pyatspi.RELATION_LABELLED_BY:
                    for j in range(rel.getNTargets()):
                        t = rel.getTarget(j)
                        out.append(t.name or "")
            return out
        return self._try(get, [])

    def size(self):
        import pyatspi

        def get():
            e = self.acc.queryComponent().getExtents(pyatspi.WINDOW_COORDS)
            return (e.x, e.y, e.width, e.height)
        return self._try(get, None)

    def doc_url(self):
        return self._try(lambda: self.acc.queryDocument().getAttributeValue("DocURL") or "", "")

    def grab_focus(self):
        return self._try(lambda: bool(self.acc.queryComponent().grabFocus()), False)


# ----------------------------------------------------------------------------------------
# Window selection
# ----------------------------------------------------------------------------------------

def _desktop_frames():
    try:
        import pyatspi
    except ImportError:              # no accessibility stack (headless, CI): no windows to choose from
        return
    desktop = pyatspi.Registry.getDesktop(0)
    for app in desktop:
        if app is None:
            continue
        try:
            app_name, pid = app.name or "", app.get_process_id()
        except Exception:
            continue
        for idx, fr in enumerate(app):
            if fr is None:
                continue
            yield app_name, pid, idx, AtspiNode(fr)


def find_window(app_filter=None):
    """The active frame (optionally restricted to apps whose name contains app_filter).
    Without an active frame of that app, the first of its frames that shows a document."""
    candidates = []
    for app_name, pid, idx, fr in _desktop_frames():
        if app_filter and app_filter.lower() not in app_name.lower():
            continue
        role = fr.role()
        if role not in ("frame", "dialog", "window", "alert", "file chooser"):
            continue
        candidates.append((app_name, pid, idx, fr))
        if "active" in fr.states():
            return app_name, pid, idx, fr
    if app_filter and candidates:
        return candidates[0]
    raise PerceptionError("no active window found through AT-SPI"
                          + (" for app %r" % app_filter if app_filter else ""))


def active_window_key():
    """(app name, pid, frame index) of the active accessible window, or None (no accessible window is
    active - e.g. a native app without accessibility has the keyboard)."""
    for app_name, pid, idx, fr in _desktop_frames():
        if "active" in fr.states():
            return (app_name, pid, idx)
    return None


def active_elsewhere(pid=None):
    """'<app>: <title>' of the window that has the keyboard when it is not the target (pid), or None.
    Typical on the uConsole: the file manager's "Removable medium is inserted" dialog after the
    device's USB drive (re)appears. Only for the not_active message (local only, never in a plan)."""
    try:
        for app_name, fpid, _idx, fr in _desktop_frames():
            if fpid != pid and "active" in fr.states():
                return clean("%s: %s" % (app_name, fr.name() or fr.role()), 80)
    except Exception:                      # noqa: BLE001 - best effort, only for a message
        return None
    return None


_FRAME_CACHE = {}   # (pid, frame index) -> frame node of the last perceive (fast re-checks)


def resolve_window(window):
    """Find the frame described by FieldSet.window again (cached node first: re-checks run
    between every typed field and must be cheap)."""
    key = (window.get("pid"), window.get("frame_index"))
    fr = _FRAME_CACHE.get(key)
    if fr is not None and fr.role() in ("frame", "dialog", "window", "alert", "file chooser"):
        return fr
    for app_name, pid, idx, fr in _desktop_frames():
        if pid == window.get("pid") and idx == window.get("frame_index"):
            _FRAME_CACHE[key] = fr
            return fr
    raise PerceptionError("the window is gone")


# ----------------------------------------------------------------------------------------
# The walk
# ----------------------------------------------------------------------------------------

MIN_FIELD_PX = 4
FRAME_ROLES = ("document web", "internal frame", "document frame")


def _is_hidden(node, states, frame_size, ancestors=()):
    """Not SHOWING/VISIBLE, smaller than a few pixels, moved off to the left/top/right, or
    inside a zero-size box (overflow:hidden; height:0). Below the fold is fine: focusing
    scrolls the page."""
    if "visible" not in states:
        return True
    ext = node.size()
    if ext is None:
        return "showing" not in states
    x, y, w, h = ext
    if w < MIN_FIELD_PX or h < MIN_FIELD_PX:
        return True
    if frame_size:
        fw, fh = frame_size
        if x + w <= 0 or x >= fw:
            return True                      # pushed out sideways (left:-9999px)
        if "showing" not in states:
            # Firefox clears SHOWING for anything outside the viewport. Scrolled out of view
            # vertically (a few screens) is a normal field; far away is a hiding trick.
            if y + h <= -4 * fh or y >= 50 * fh:
                return True
        elif y + h <= 0:
            return True
    elif "showing" not in states:
        return True
    for anc in ancestors[-3:]:
        a = anc.size()
        if a is not None and (a[2] < 1 or a[3] < 1):
            return True
    return False


def find_document(frame, frame_size=None):
    """The visible web document inside a browser frame: (node, path) or (None, None).
    Background tabs are not 'showing'."""
    stack, seen = [(frame, [])], 0
    while stack:
        node, path = stack.pop()
        seen += 1
        if seen > MAX_NODES:
            break
        role = node.role()
        if role == "document web" and node is not frame:
            if "showing" in node.states():
                return node, path
            continue
        if len(path) > 12 or role in SKIP_SUBTREE_ROLES:
            continue
        kids = node.children()
        for i in range(len(kids) - 1, -1, -1):
            if kids[i] is not None:
                stack.append((kids[i], path + [i]))
    return None, None


def walk_fields(root, root_path, frame_size=None, domain=None, extras=None):
    """Collect input fields and page text below root, in document order.
    Nested documents (iframes) of another domain are skipped: their fields would be planned
    under the top page's domain."""
    fields, texts, headings = [], [], []
    seen_texts = set()
    state = {"heading": "", "recent": [], "nodes": 0, "hidden": 0, "frames": 0}
    stack = []

    def add_text(s):
        s = clean(s)
        if not s or s in seen_texts:
            return
        seen_texts.add(s)
        state["recent"].append(s)
        del state["recent"][:-3]
        if len(texts) < MAX_TEXTS:
            texts.append(s)

    def visit(node, path, depth):
        state["nodes"] += 1
        if state["nodes"] > MAX_NODES or depth > MAX_DEPTH:
            return
        role = node.role()
        if role in FRAME_ROLES and node is not root:
            # A nested document (iframe): keep it only if it is on exactly the page's domain.
            doc = node
            if role != "document web":
                kids = [k for k in node.children() if k is not None]
                doc = kids[0] if len(kids) == 1 and kids[0].role() == "document web" else None
            if doc is None or not domain or domain_of(doc.doc_url()) != domain:
                state["frames"] += 1
                return
        if role in FIELD_ROLES:
            states = node.states()
            if "editable" not in states and role != "spin button":
                return
            if _is_hidden(node, states, frame_size, stack):
                state["hidden"] += 1
                return
            attrs = node.attrs()
            labels = [clean(x) for x in node.labelled_by() if clean(x)]
            name = clean(node.name())
            label = " ".join(labels)
            near = ""
            for t in reversed(state["recent"]):
                if t not in (label, name):
                    near = t
                    break
            fields.append(Field(
                id="f%d" % len(fields),
                role="textarea" if role == "entry" and "multi line" in states else FIELD_ROLES[role],
                name=name,
                label=label,
                placeholder=clean(attrs.get("placeholder-text", "")),
                description=clean(node.description()),
                input_type=attrs.get("text-input-type", "password" if role == "password text" else ""),
                html_id=attrs.get("id", "")[:40],
                required="required" in states,
                focused="focused" in states,
                heading=state["heading"],
                near_text=near,
                path=list(path),
                bbox=list(node.size() or ()) or None,
            ))
            # Never descend into an input and never read its text: it may hold a secret.
            return
        if role in SKIP_SUBTREE_ROLES:
            return
        if role in ("heading",):
            h = clean(node.text()) or clean(node.name())
            if h:
                state["heading"] = h
                if len(headings) < MAX_HEADINGS:
                    headings.append(h)
                add_text(h)
        elif role in TEXT_ROLES:
            own = node.text()
            if own:
                add_text(own)
        elif role in ALERT_ROLES:
            t = clean(node.text()) or clean(node.name())
            if extras is not None and t:
                extras.setdefault("alerts", []).append(t)
            add_text(t)
        elif role in NAMED_ROLES:
            if extras is not None and role in ("push button", "link", "check box", "radio button"):
                nm = clean(node.name(), 40)
                if nm:
                    extras.setdefault("buttons", []).append(nm)
            add_text(node.name())
        stack.append(node)
        for i, ch in enumerate(node.children()):
            if ch is not None:
                visit(ch, path + [i], depth + 1)
        stack.pop()

    visit(root, list(root_path), 0)
    return fields, texts, headings, state["hidden"], state["nodes"], state["frames"]


def kind_of_app(app_name, has_doc):
    n = (app_name or "").lower()
    if has_doc or any(b == n or n.startswith(b) for b in BROWSERS):
        return "browser"
    if any(t == n for t in TERMINALS):
        return "terminal"
    return "native"


def perceive(app_filter=None, settle=True):
    """AT-SPI perception of the active window -> FieldSet."""
    t0 = time.monotonic()
    try:
        import pyatspi  # noqa: F401
    except ImportError as e:
        raise PerceptionError("pyatspi is not installed (apt install python3-pyatspi)") from e
    app_name, pid, idx, frame = find_window(app_filter)
    t1 = time.monotonic()
    ext = frame.size()
    frame_size = (ext[2], ext[3]) if ext else None
    fs = FieldSet(source="atspi", app_name=app_name, window_title=clean(frame.name(), 200),
                  window={"pid": pid, "frame_index": idx, "app": app_name,
                          "active": "active" in frame.states()})
    if not fs.window["active"]:
        other = active_elsewhere(pid)
        if other:
            fs.window["active_other"] = other
    _FRAME_CACHE[(pid, idx)] = frame
    doc, doc_path = find_document(frame, frame_size)
    if doc is not None:
        fs.window["doc_path"] = list(doc_path)
        for _ in range(15):                    # page still loading: fields may lack a layout
            if "busy" not in doc.states():
                break
            time.sleep(0.1)
        fs.url = doc.doc_url()[:512] or None
        fs.domain = domain_of(fs.url)
        fs.page_title = clean(doc.name(), 200)
        root, root_path = doc, doc_path
        if fs.page_title and fs.window_title and fs.page_title not in fs.window_title:
            fs.warnings.append("window title and page title differ: accessibility tree may be stale")
    else:
        root, root_path = frame, []
    fs.app_kind = kind_of_app(app_name, doc is not None)
    if fs.app_kind == "browser" and doc is None:
        fs.warnings.append("browser without an accessible document: start it with accessibility on")
    t2 = time.monotonic()
    extras = {}
    fields, texts, headings, hidden, nodes, frames = walk_fields(root, root_path, frame_size, fs.domain, extras)
    for _ in range(3 if settle else 0):        # a page that has just been opened may not be laid out yet
        if fields or doc is None:
            break
        time.sleep(0.3)
        extras = {}
        fields, texts, headings, hidden, nodes, frames = walk_fields(root, root_path, frame_size, fs.domain, extras)
    if frames:
        fs.warnings.append("%d embedded frame(s) from other sites ignored" % frames)
    t3 = time.monotonic()
    fs.fields, fs.texts, fs.headings, fs.skipped_hidden = fields, texts, headings, hidden
    fs.alerts, fs.buttons = extras.get("alerts", [])[:6], extras.get("buttons", [])[:20]
    fs.busy = doc is not None and "busy" in doc.states()
    if fs.app_kind in ("native", "terminal"):
        native_app(fs, frame)
    if nodes > MAX_NODES:
        fs.warnings.append("page too large: walk stopped after %d nodes" % MAX_NODES)
    fs.timing_ms = {"atspi_window": int((t1 - t0) * 1000), "atspi_document": int((t2 - t1) * 1000),
                    "atspi_walk": int((t3 - t2) * 1000), "atspi_total": int((t3 - t0) * 1000),
                    "atspi_nodes": nodes}
    return fs


def find_role(root, role, limit=2000):
    """(node, path) of the first element with that role (breadth first), or (None, None)."""
    queue, seen = [(root, [])], 0
    while queue and seen < limit:
        node, path = queue.pop(0)
        seen += 1
        if node.role() == role:
            return node, path
        for i, k in enumerate(node.children()):
            if k is not None:
                queue.append((k, path + [i]))
    return None, None


def native_app(fs, frame):
    """Native dialogs and terminals: bind to app:<id>; a terminal waiting at a password
    prompt becomes one field (the terminal itself, focused like any input); system password
    prompts (sudo, su, polkit) are refused."""
    from .. import prompts
    if prompts.is_system_app(fs.app_name, [fs.window_title] + fs.texts[:6] + [f.best_label() for f in fs.fields]):
        fs.refusal = "this is a system password prompt (sudo / su / polkit): InkVault never types it"
        fs.fields = []
        return
    term, tpath = find_role(frame, "terminal")
    if term is not None and not fs.fields:
        fs.app_kind = "terminal"
        lines = term.text_tail().replace(OBJ_CHAR, " ").splitlines()
        try:
            p = prompts.last_prompt(lines, fs.app_name)
        except prompts.SystemPrompt:
            fs.refusal = "the terminal asks for a system password (sudo / su): InkVault never types it"
            return
        if p is None or p.app_id is None:
            return
        fs.domain = p.app_id
        st = term.states()
        fs.fields = [Field(id="f0", role="password" if p.field_type == "password" else "text",
                           name=clean(term.name()), label=clean(p.label), heading=p.what,
                           input_type="password" if p.field_type == "password" else "text",
                           focused="focused" in st, path=list(tpath), bbox=list(term.size() or ()) or None)]
        fs.terminal_prompt = True
        return
    if fs.fields:
        fs.domain = prompts.app_id_for(fs.app_name)


def node_at(frame, path):
    node = frame
    for i in path:
        kids = node.children()
        if i >= len(kids) or kids[i] is None:
            return None
        node = kids[i]
    return node


def focus_field(fs, field_id):
    """Focus a field of a FieldSet again (before the device types into it).
    Checks that the element at the stored path is still the same kind of field."""
    f = fs.field_by_id(field_id)
    _, node = _planned_node(fs, f)
    node.grab_focus()
    for _ in range(10):
        if "focused" in node.states():
            return True
        time.sleep(0.02)
    raise PerceptionError("could not focus field %s" % field_id)


def remap_field(fs, f, frame):
    """The page's accessibility tree was rebuilt (e.g. right after a tab opened): find the same
    field again by role + label + HTML id on the same domain, and update its path. -> node or None."""
    doc, doc_path = find_document(frame)
    if doc is None or (fs.domain and domain_of(doc.doc_url()) != fs.domain):
        return None
    fields = walk_fields(doc, doc_path, None, fs.domain)[0]
    same = [g for g in fields if g.role == f.role and g.best_label() == f.best_label()
            and (g.html_id == f.html_id or not f.html_id)]
    if len(same) != 1:
        return None
    f.path = same[0].path
    fs.window["doc_path"] = list(doc_path)
    return node_at(frame, f.path)


def _planned_node(fs, f):
    """The element at the planned path, if it is still the same kind of field (a
    planned password field must still be a password field - not a "show password" text box)."""
    frame = resolve_window(fs.window)
    node = node_at(frame, f.path)
    if node is None or FIELD_ROLES.get(node.role()) is None or clean(node.name()) != f.name:
        if not fs.terminal_prompt:
            node = remap_field(fs, f, frame) or node
    if node is None:
        raise PerceptionError("field %s is gone" % f.id)
    role = FIELD_ROLES.get(node.role())
    if node.role() == TERMINAL_ROLE and fs.terminal_prompt:
        return frame, node                     # a terminal prompt: the terminal itself is the field
    if f.role == "password" and role != "password":
        raise PerceptionError("field %s is no longer a password field (it would show the secret)" % f.id)
    if role is None or clean(node.name()) != f.name:
        raise PerceptionError("field %s changed" % f.id)
    return frame, node


def field_status(fs, field_id):
    """Right before / after the device types: is the planned element still the focused one,
    and is the window still on the planned domain? -> (focused: bool, domain: str|None).
    Raises PerceptionError if the element is gone or no longer the planned kind of field."""
    f = fs.field_by_id(field_id)
    frame, node = _planned_node(fs, f)
    # The node's own FOCUSED state is not enough - a popup / another window can hold the
    # keyboard while the element still reports focused. The window itself must be the active one.
    focused = "focused" in node.states() and "active" in frame.states()
    domain = None
    if fs.app_kind == "browser":
        doc = node_at(frame, fs.window["doc_path"]) if fs.window.get("doc_path") else None
        if doc is None or doc.role() != "document web" or "showing" not in doc.states():
            doc, _ = find_document(frame)
        domain = domain_of(doc.doc_url()) if doc is not None else None
    return focused, domain


def focus_probe(fs, field_id):
    """A cheap check for the watcher that runs while the device types: one state query of the
    planned element (no tree walk). The probe returns True while that element has the focus."""
    f = fs.field_by_id(field_id)
    frame, node = _planned_node(fs, f)

    def probe():
        st = node.states()
        return "focused" in st and "showing" in st and "active" in frame.states()
    return probe


def focused_element(fs, limit=3000):
    """Short description of the element that has the focus now ("entry 'Search'"), or None.
    Names and roles only: never the element's text."""
    frame = resolve_window(fs.window)
    stack, seen = [frame], 0
    while stack and seen < limit:
        node = stack.pop()
        seen += 1
        st = node.states()
        if "focused" in st and node is not frame:
            return "%s %r" % (node.role() or "element", clean(node.name(), 40))
        kids = node.children()
        stack.extend(k for k in reversed(kids) if k is not None)
    return None


def typed_char_count(fs, field_id):
    """Characters in the planned field after typing, or None when not reliably readable."""
    f = fs.field_by_id(field_id)
    if fs.terminal_prompt or f is None or (f.input_type or "").lower() == "password" or f.role == "password":
        return None
    _, node = _planned_node(fs, f)
    get = getattr(node, "char_count_or_none", None)
    return get() if get else node.char_count()


def field_char_count(fs, field_id):
    """Characters already in the planned field (count only, never the text)."""
    f = fs.field_by_id(field_id)
    _, node = _planned_node(fs, f)
    if fs.terminal_prompt:
        return 0
    return node.char_count()
