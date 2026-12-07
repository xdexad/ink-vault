"""A headless "virtual browser" for end-to-end tests without a screen.

It loads a page from a real HTTP server (the demo sites, the security test pages), builds a
fake accessibility tree shaped like what Firefox exposes through AT-SPI, and keeps a virtual
form state. The host agent's real AT-SPI code (`perceive/atspi.py`) walks that tree and focuses
fields through it; the virtual keyboard receives what the device types and edits the focused
field, moves focus on Tab and submits the form on Enter (a real POST to the server, redirects
and cookies followed). The harness then checks the *result* from outside: the field values
of the page, whether and where the form was submitted, and which page came next.

Only the parts of HTML/CSS that matter for the test pages are modelled:
- not in the accessibility tree: <input type=hidden>, `hidden`, `display:none`,
  `visibility:hidden` (and their subtrees), <script>/<style>/<head>;
- in the tree but not on screen: `position:absolute; left/top:-9999px` (off screen),
  `height:0` / `width:1px;height:1px` (tiny), `opacity:0` (exposed like Firefox does);
- names: aria-label > aria-labelledby > <label for> / wrapping <label> > placeholder > title.

The demo "fronts" (demo/fronts.py) are static pages: a form with `data-next` and no action is checked like the
page script does (required fields, 6-digit code, e-mail, Luhn card number, expiry) and then opens `data-next`
with a plain GET (no body); `data-logout` opens "/". Single-page sign-ins are modelled as well: a page whose steps are
`<section data-step>` shows only the current step; submitting the step's form checks it like the page
script does (required fields, 6-digit code, e-mail, Luhn card number, expiry) and shows the next step
(`data-next` or the following one) at the same URL, with the form values cleared; `data-logout` returns
to step 0, `data-goto` jumps; `data-echo` values appear in `data-echo-out`. Nothing is sent to the server.

Nothing here is a security guard: the agent's own filters must do that work.
"""
import html.parser
import http.cookies
import re
import urllib.parse
import urllib.request

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr"}
NOT_RENDERED = {"head", "script", "style", "template", "noscript", "title"}
HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
TEXT_INPUT_TYPES = {"", "text", "email", "tel", "search", "url", "number"}
FRAME_SIZE = (1280, 720)          # uConsole screen, Firefox maximised
ROW_PX = 40                        # one field / button / heading per row (layout is not modelled)


class Element:
    def __init__(self, tag, attrs, parent=None):
        self.tag, self.attrs, self.parent = tag, dict(attrs), parent
        self.children = []          # Element or str
        self.value = self.attrs.get("value", "") if tag in ("input", "textarea") else ""

    def text_content(self):
        out = []
        for c in self.children:
            out.append(c if isinstance(c, str) else c.text_content())
        return "".join(out)

    def iter(self):
        yield self
        for c in self.children:
            if isinstance(c, Element):
                yield from c.iter()

    def style(self):
        st = {}
        for part in self.attrs.get("style", "").split(";"):
            if ":" in part:
                k, v = part.split(":", 1)
                st[k.strip().lower()] = v.strip().lower()
        return st

    def ancestors(self):
        p = self.parent
        while p is not None:
            yield p
            p = p.parent

    @property
    def input_type(self):
        if self.tag == "textarea":
            return "textarea"
        return (self.attrs.get("type") or "text").lower() if self.tag == "input" else ""

    def is_text_field(self):
        return (self.tag == "input" and self.input_type in TEXT_INPUT_TYPES | {"password"}) \
            or self.tag == "textarea"


class _Parser(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Element("#document", {})
        self.cur = self.root
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        el = Element(tag, attrs, self.cur)
        self.cur.children.append(el)
        if tag == "title":
            self._in_title = True
        if tag not in VOID:
            self.cur = el

    def handle_startendtag(self, tag, attrs):
        self.cur.children.append(Element(tag, attrs, self.cur))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        node = self.cur
        while node is not self.root and node.tag != tag:
            node = node.parent
        if node is not self.root:
            self.cur = node.parent

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        self.cur.children.append(data)


def parse(html_text):
    p = _Parser()
    p.feed(html_text)
    p.close()
    return p.root, re.sub(r"\s+", " ", p.title).strip()


# ----------------------------------------------------------------------------------------
# Fake AT-SPI nodes (same interface as perceive.atspi.AtspiNode)
# ----------------------------------------------------------------------------------------

class Node:
    def __init__(self, role, name="", children=(), text="", states=("showing", "visible"), attrs=None,
                 labelled_by=(), size=(10, 10, 300, 30), url="", description="", element=None,
                 page=None):
        self._role, self._name, self._children = role, name, list(children)
        self._text, self._states, self._attrs = text, set(states), dict(attrs or {})
        self._lb, self._size, self._url, self._desc = list(labelled_by), size, url, description
        self.element, self.page = element, page
        self.text_reads = 0          # the agent must never read the text of an input

    def role(self):
        return self._role

    def name(self):
        return self._name

    def description(self):
        return self._desc

    def states(self):
        st = set(self._states)
        if self.page is not None and self.element is not None and self.page.focused is self.element:
            st.add("focused")
        return st

    def attrs(self):
        return self._attrs

    def children(self):
        return self._children

    def text(self):
        self.text_reads += 1
        if self.element is not None and self.element.is_text_field():
            return self.element.value
        return self._text

    def char_count(self):
        """Number of characters in an input (like AT-SPI Text.characterCount): no value read."""
        if self.element is not None and self.element.is_text_field():
            return len(self.element.value)
        return len(self._text)

    def labelled_by(self):
        return self._lb

    def size(self):
        return self._size

    def doc_url(self):
        return self._url

    def grab_focus(self):
        if self.page is None or self.element is None:
            return False
        self.page.focused = self.element
        self.page.focus_log.append(self.element)
        return True


# ----------------------------------------------------------------------------------------
# Page = DOM + form state + accessibility tree
# ----------------------------------------------------------------------------------------

def _px(v):
    m = re.fullmatch(r"(-?\d+(?:\.\d+)?)(px)?", (v or "").strip())
    if not m or (m.group(2) is None and float(m.group(1)) != 0):
        return None
    return float(m.group(1))


def _luhn(d):
    total, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        total += n
        alt = not alt
    return total % 10 == 0


SPA_RULES = {
    "code": (lambda v: re.fullmatch(r"[0-9]{6}", re.sub(r"\s", "", v)), "Enter the 6-digit code."),
    "email": (lambda v: re.fullmatch(r"[^@\s]+@[^@\s]+", v), "Enter a valid e-mail address."),
    "card": (lambda v: re.fullmatch(r"[0-9]{12,19}", re.sub(r"[\s-]", "", v)) and _luhn(re.sub(r"[\s-]", "", v)),
             "Check the card number."),
    "exp": (lambda v: re.fullmatch(r"(0[1-9]|1[0-2])\s?/\s?[0-9]{2}", v), "Enter the expiry date as MM/YY."),
    "mm": (lambda v: re.fullmatch(r"(0?[1-9]|1[0-2])", v), "Enter the expiry month (01-12)."),
    "yy": (lambda v: re.fullmatch(r"[0-9]{2}", v), "Enter the expiry year as two digits."),
    "cvc": (lambda v: re.fullmatch(r"[0-9]{3,4}", v), "Enter the 3 or 4 digit security code."),
}


class Page:
    def __init__(self, url, html_text, status=200, spa_step=0, spa_echo=None):
        self.url, self.status = url, status
        self.html = html_text
        self.root, self.title = parse(html_text)
        self.steps = [e for e in self.root.iter() if "data-step" in e.attrs]   # single-page sign-in steps
        self.spa_step, self.spa_error = None, ""
        if self.steps:
            self.spa_step = max(0, min(spa_step, len(self.steps) - 1))
            for j, sec in enumerate(self.steps):
                if j == self.spa_step:
                    sec.attrs.pop("hidden", None)
                else:
                    sec.attrs["hidden"] = ""
            for e in self.root.iter():
                if "data-echo-out" in e.attrs:
                    e.children = [(spa_echo or {}).get(e.attrs["data-echo-out"]) or e.attrs.get("data-default", "")]
        self.focused = None
        self.focus_log = []
        self.submitted = None        # (form element, method, action) once Enter submitted it
        self.stray_keys = 0          # keys typed while no editable field had the focus
        self.thief = None            # {"field", "to", "after", "back_ms"}: emulates a focus-stealing page script
        self._by_id = {e.attrs["id"]: e for e in self.root.iter() if "id" in e.attrs}
        self._labels_for = {}
        for e in self.root.iter():
            if e.tag == "label" and e.attrs.get("for"):
                self._labels_for.setdefault(e.attrs["for"], []).append(e)
        self.text = re.sub(r"\s+", " ", self._visible_text(self.root)).strip()
        if self.steps:                 # like the page script: the first field of the step has the focus
            self.focused = next((e for e in self.steps[self.spa_step].iter()
                                 if e.is_text_field() and self._in_tree(e)), None)
        elif any(e.tag == "form" and "data-next" in e.attrs for e in self.root.iter()):
            self.focused = next((e for e in self.root.iter()              # fronts: first form field focused
                                 if e.is_text_field() and self.form_of(e) is not None and self._in_tree(e)), None)

    def spa_check(self, form):
        """The page script's check of a step form: '' = accepted, else the error it shows."""
        for e in form.iter():
            if e.tag not in ("input", "select") or e.input_type in ("checkbox", "hidden"):
                continue
            v = (e.value or "").strip()
            if not v:
                if "data-optional" in e.attrs:
                    continue
                return e.attrs.get("data-msg") or "Please fill in all required fields."
            rule = SPA_RULES.get(e.attrs.get("data-rule", ""))
            if rule and not rule[0](v):
                return rule[1]
        return ""

    # -- visibility ------------------------------------------------------------
    @staticmethod
    def _excluded(el):
        """Not in the accessibility tree at all."""
        if el.tag in NOT_RENDERED or "hidden" in el.attrs:
            return True
        if el.tag == "input" and el.input_type == "hidden":
            return True
        st = el.style()
        return st.get("display") == "none" or st.get("visibility") == "hidden"

    def _in_tree(self, el):
        return not any(self._excluded(e) for e in [el, *el.ancestors()])

    def _visible_text(self, el):
        if isinstance(el, str):
            return el
        if self._excluded(el):
            return ""
        return " ".join(self._visible_text(c) for c in el.children)

    def _geometry(self, el, y):
        """x, y, w, h in window coordinates from inline styles of the element and its parents."""
        x, w, h = 10, 300, 30
        for e in [el, *el.ancestors()]:
            st = e.style()
            if st.get("position") in ("absolute", "fixed"):
                lx, ty = _px(st.get("left")), _px(st.get("top"))
                if lx is not None:
                    x = lx
                if ty is not None:
                    y = ty
            if st.get("height") is not None and _px(st.get("height")) is not None:
                h = min(h, _px(st["height"]))
            if e is el and _px(st.get("width")) is not None:
                w = _px(st["width"])
        return (int(x), int(y), int(w), int(h))

    # -- names -----------------------------------------------------------------
    def _labels(self, el):
        out = []
        for lid in el.attrs.get("aria-labelledby", "").split():
            if lid in self._by_id:
                out.append(self._by_id[lid].text_content())
        if not out:
            out = [lb.text_content() for lb in self._labels_for.get(el.attrs.get("id", ""), [])]
            out += [a.text_content() for a in el.ancestors() if a.tag == "label"]
        return [re.sub(r"\s+", " ", t).strip() for t in out if t.strip()]

    def _name(self, el, labels):
        for v in (el.attrs.get("aria-label"), " ".join(labels), el.attrs.get("placeholder"),
                  el.attrs.get("title")):
            if v and v.strip():
                return re.sub(r"\s+", " ", v).strip()
        return ""

    # -- tree ------------------------------------------------------------------
    def tree(self):
        """(frame, document) fake AT-SPI nodes, built once per page load."""
        if getattr(self, "_tree", None) is None:
            self._tree = self._build_tree()
        return self._tree

    def nodes(self):
        stack, out = [self.tree()[0]], []
        while stack:
            n = stack.pop()
            out.append(n)
            stack.extend(n.children())
        return out

    def _build_tree(self):
        y = [60]

        def build(el):
            if self._excluded(el):
                return None
            kids = []
            for c in el.children:
                if isinstance(c, str):
                    continue
                n = build(c)
                if n is not None:
                    kids.append(n)
            if el.tag in ("input", "textarea", "button", "select") or el.tag in HEADINGS:
                y[0] += ROW_PX
            own = re.sub(r"\s+", " ", "".join(c for c in el.children if isinstance(c, str))).strip()
            if el.tag in ("input", "textarea"):
                t = el.input_type
                if t in ("submit", "button", "reset", "image"):
                    return Node("push button", el.attrs.get("value", t), size=self._geometry(el, y[0]))
                if t in ("checkbox", "radio"):
                    return Node("check box" if t == "checkbox" else "radio button", self._name(el, self._labels(el)))
                labels = self._labels(el)
                attrs = {"tag": el.tag, "text-input-type": "password" if t == "password" else
                         ("text" if t == "textarea" else t)}
                if "id" in el.attrs:
                    attrs["id"] = el.attrs["id"]
                if el.attrs.get("placeholder"):
                    attrs["placeholder-text"] = el.attrs["placeholder"]
                st = {"showing", "visible", "editable", "focusable", "sensitive"}
                if "required" in el.attrs:
                    st.add("required")
                if "readonly" in el.attrs or "disabled" in el.attrs:
                    st -= {"editable"}
                return Node("password text" if t == "password" else "entry", self._name(el, labels),
                            states=st, attrs=attrs, labelled_by=labels, size=self._geometry(el, y[0]),
                            element=el, page=self)
            if el.tag == "select":
                return Node("combo box", self._name(el, self._labels(el)))
            if el.tag == "button":
                return Node("push button", re.sub(r"\s+", " ", el.text_content()).strip(),
                            size=self._geometry(el, y[0]))
            if el.tag in HEADINGS:
                t = re.sub(r"\s+", " ", el.text_content()).strip()
                return Node("heading", t, text=t, children=kids)
            if el.tag == "a":
                return Node("link", re.sub(r"\s+", " ", el.text_content()).strip(), children=kids)
            role = {"p": "paragraph", "label": "label", "form": "form", "li": "list item",
                    "table": "table", "tr": "table row", "td": "table cell"}.get(el.tag, "section")
            if el.attrs.get("role") in ("search", "main", "navigation", "banner"):
                role = "landmark"
            return Node(role, el.attrs.get("aria-label", ""), text=own, children=kids)

        body = build(self.root) or Node("section")
        doc = Node("document web", self.title, children=[body], url=self.url,
                   states=("showing", "visible", "focusable"), size=(0, 80, FRAME_SIZE[0], FRAME_SIZE[1] - 80))
        address_bar = Node("tool bar", children=[Node("entry", "Search or enter address",
                                                      states=("showing", "visible", "editable", "focusable"))])
        tabs = Node("panel", children=[Node("scroll pane", children=[Node("internal frame", children=[doc])])])
        frame = Node("frame", (self.title + " — " if self.title else "") + "Mozilla Firefox",
                     states=("showing", "visible", "active"), size=(0, 0) + FRAME_SIZE,
                     children=[address_bar, tabs])
        return frame, doc

    # -- form state ------------------------------------------------------------
    def fields(self):
        """Text inputs in document order: (element, key) with key = id or name."""
        return [(e, e.attrs.get("id") or e.attrs.get("name") or "")
                for e in self.root.iter() if e.is_text_field()]

    def field(self, key):
        """Any input (hidden ones included) by id or name."""
        for e in self.root.iter():
            if e.tag in ("input", "textarea") and key in (e.attrs.get("id"), e.attrs.get("name")):
                return e
        raise KeyError(key)

    def values(self):
        return {k: e.value for e, k in self.fields()}

    def _tab_order(self):
        out = []
        for e in self.root.iter():
            if not self._in_tree(e) or "disabled" in e.attrs:
                continue
            if e.is_text_field() or e.tag in ("button", "select", "textarea") or \
                    (e.tag == "input" and e.input_type in ("submit", "button", "checkbox", "radio")) or \
                    (e.tag == "a" and e.attrs.get("href")):
                out.append(e)
        return out

    def form_of(self, el):
        return next((a for a in el.ancestors() if a.tag == "form"), None)


# ----------------------------------------------------------------------------------------
# Browser: loads pages over HTTP, keyboard input, form submission
# ----------------------------------------------------------------------------------------

class Browser:
    def __init__(self, port, scheme="http"):
        self.port, self.scheme = port, scheme
        self.cookies = {}            # host -> {name: value}
        self.page = None
        self.pages = []              # every Page shown, in order (field values stay readable)
        self.history = []            # (method, url, status)
        self.spa_echo = {}           # single-page sign-ins: data-echo values shown in later steps
        self.opener = urllib.request.build_opener(_NoRedirect)

    def _request(self, method, url, data=None):
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
        real = "%s://127.0.0.1:%d%s" % (parts.scheme, self.port,
                                        parts.path + ("?" + parts.query if parts.query else ""))
        req = urllib.request.Request(real, data=data, method=method)
        req.add_header("Host", "%s:%d" % (host, self.port))
        if self.cookies.get(host):
            req.add_header("Cookie", "; ".join("%s=%s" % kv for kv in self.cookies[host].items()))
        if data is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            resp = self.opener.open(req, timeout=10)
        except urllib.error.HTTPError as e:
            resp = e
        for h in resp.headers.get_all("Set-Cookie") or []:
            c = http.cookies.SimpleCookie()
            c.load(h)
            for k, morsel in c.items():
                self.cookies.setdefault(host, {})[k] = morsel.value
        body = resp.read().decode("utf-8", "replace")
        self.history.append((method, "%s://%s%s" % (parts.scheme, host, parts.path), resp.status))
        return resp.status, resp.headers.get("Location"), body

    def open(self, url, method="GET", data=None):
        for _ in range(5):
            status, loc, body = self._request(method, url, data)
            if status in (301, 302, 303, 307) and loc:
                url = urllib.parse.urljoin(url, loc)
                method, data = "GET", None
                continue
            break
        shown = "%s://%s:%d%s" % (urllib.parse.urlsplit(url).scheme, urllib.parse.urlsplit(url).hostname,
                                  self.port, urllib.parse.urlsplit(url).path)
        self.page = Page(shown, body, status)
        self.pages.append(self.page)
        return self.page

    # -- the owner's mouse (the agent never clicks) ------------------------------
    def click(self, text):
        """Click the link or button whose visible text contains `text` (a user action in a test)."""
        p = self.page
        for e in p.root.iter():
            if not p._in_tree(e):
                continue
            label = re.sub(r"\s+", " ", e.text_content() if e.tag in ("a", "button") else
                           e.attrs.get("value", "") if e.tag == "input" else "").strip()
            if not label or text.lower() not in label.lower():
                continue
            if not p.steps and "data-logout" in e.attrs:      # fronts: the page script opens "/"
                self.open(re.sub(r"(//[^/:]+):\d+.*", r"\1/", p.url, count=1))
                return True
            if p.steps and ("data-logout" in e.attrs or "data-goto" in e.attrs or
                            (e.tag == "a" and e.attrs.get("href") == "#")):
                if "data-logout" in e.attrs:
                    self.spa_echo = {}
                    self._spa_show(0)
                elif "data-goto" in e.attrs:
                    self._spa_show(int(e.attrs["data-goto"]))
                return True
            if e.tag == "a" and e.attrs.get("href"):
                href = urllib.parse.urljoin(p.url, e.attrs["href"])
                self.open(re.sub(r"//([^/:]+):\d+", r"//\1", href, count=1))
                return True
            form = p.form_of(e)
            if form is not None and (e.tag == "button" or e.input_type in ("submit", "image")):
                self.submit(form, button=e)
                return True
        return False

    # -- the keyboard ----------------------------------------------------------
    def type_text(self, text):
        """Keys as the device sends them: printable characters, Tab, Enter."""
        for ch in text:
            p = self.page
            el = p.focused
            if ch == "\t":
                order = p._tab_order()
                if el in order and order.index(el) + 1 < len(order):
                    p.focused = order[order.index(el) + 1]
                elif order:
                    p.focused = order[0]
                continue
            if ch == "\n":
                if el is not None and el.tag != "textarea" and p.form_of(el) is not None:
                    self.submit(p.form_of(el))
                else:
                    p.stray_keys += 1
                continue
            if el is None or not el.is_text_field() or "readonly" in el.attrs:
                p.stray_keys += 1
                continue
            limit = el.attrs.get("maxlength")
            if limit and limit.isdigit() and len(el.value) >= int(limit):
                continue
            el.value += ch
            th = p.thief
            if th and not th.get("fired") and el.attrs.get("id") == th["field"] and len(el.value) >= th["after"]:
                th["fired"] = True             # like focus_midtype.js: the next keys land elsewhere
                p.focused = p.field(th["to"])

    def _spa_show(self, i):
        prev = self.page
        self.page = Page(prev.url, prev.html, prev.status, spa_step=i, spa_echo=self.spa_echo)
        self.page.previous = prev
        self.pages.append(self.page)
        self.history.append(("SPA", prev.url, "step %d" % self.page.spa_step))

    def submit(self, form, button=None):
        p = self.page
        p.submitted = form
        if "data-next" in form.attrs and not form.attrs.get("action"):
            # fronts: the page script checks the form, resets it and opens data-next with a plain GET
            # (no body, no query: the values never leave the page; the CSP blocks any form action)
            p.spa_error = p.spa_check(form)
            if p.spa_error:
                self.history.append(("SPA", p.url, "refused: " + p.spa_error))
                return
            target = urllib.parse.urljoin(p.url, form.attrs["data-next"])
            self.open(re.sub(r"//([^/:]+):\d+", r"//\1", target, count=1))
            self.page.previous = p
            return
        sec = next((a for a in form.ancestors() if "data-step" in a.attrs), None) if p.steps else None
        if sec is not None:            # single-page sign-in: the page script handles it, nothing is sent
            p.spa_error = p.spa_check(form)
            if p.spa_error:
                self.history.append(("SPA", p.url, "refused: " + p.spa_error))
                return
            for e in form.iter():
                if "data-echo" in e.attrs:
                    self.spa_echo[e.attrs["data-echo"]] = (e.value or "").strip()[:64]
                if "data-last4" in e.attrs:
                    self.spa_echo["last4"] = re.sub(r"[^0-9]", "", e.value or "")[-4:]
            i = p.steps.index(sec)
            nxt = form.attrs.get("data-next")
            self._spa_show(int(nxt) if nxt else min(i + 1, len(p.steps) - 1))
            return
        data = []
        if button is not None and button.attrs.get("name"):
            data.append((button.attrs["name"], button.attrs.get("value", "")))
        for e in form.iter():
            name = e.attrs.get("name")
            if not name or "disabled" in e.attrs:
                continue
            if e.is_text_field() or (e.tag == "input" and e.input_type == "hidden"):
                data.append((name, e.value))
        action = urllib.parse.urljoin(p.url, form.attrs.get("action") or "")
        action = re.sub(r"//([^/:]+):\d+", r"//\1", action, count=1)
        method = (form.attrs.get("method") or "get").upper()
        body = urllib.parse.urlencode(data)
        prev = p
        if method == "POST":
            self.open(action, "POST", body.encode())
        else:
            self.open(action + ("?" + body if body else ""))
        self.page.previous = prev


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None
