#!/usr/bin/env python3
"""InkVault demo "fronts": sixteen fictional sign-in sites made of static pages (HTML + CSS + JS inline).

Every site imitates a familiar KIND of service (webmail, code hosting, retail bank, government portal,
router admin page, ...) with an invented name and its own simple logo (demo/brands.json: fictional demo
brands drawn for InkVault). Nothing here belongs to a real brand.

No backend. Each step of a sign-in is its own page (/, /password, /verify, ...). Pressing the button checks
the form in the page and then just opens the next page; the typed values are cleared and go nowhere. A
Content-Security-Policy (`form-action 'none'; connect-src 'none'`) makes sure a form can never send anything,
even with scripts turned off. No cookies, no storage. "Sign out" opens the first page again.

Each site lives on its own host name, so the device's domain binding sees an exact domain:

    local:   http://<label>.localhost:8800/        (demo/server.py routes by the Host header)
    public:  https://<label>.<base-domain>/         (python3 demo/server.py --base <base-domain> behind a
                                                    TLS proxy, or the static export below)

Static export for any web server with wildcard sub-domains (one DNS label per site, so one *.<base>
certificate covers all of them):

    python3 demo/fronts.py --export OUT_DIR        # OUT_DIR/<label>/index.html, OUT_DIR/<label>/<step>/index.html
    python3 demo/fronts.py --list                  # labels, kinds and what each sign-in asks for

    nginx:  server_name ~^(?<site>[a-z0-9-]+)\\.demo\\.example$;  root /srv/fronts/$site;
            location / { try_files $uri $uri/index.html =404; }

The pages accept any non-empty values (codes: any 6 digits; cards: any number passing the Luhn check), so
nothing secret is written into the page source. `CATALOG` (also as demo/catalog.py) describes every site for
the end-to-end harness: pages, input names -> field types, next page, the signed-in page.
"""
import argparse
import html
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
FOOTER = "Fictional demo for InkVault — not a real login. Nothing you type leaves this page."
DONE_TEXT = "You are signed in."
# Content Security Policy: scripts, styles and images from the site itself only (no inline code), nothing sent anywhere.
META_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'none'; "
            "form-action 'none'; base-uri 'none'; object-src 'none'")
CSP = META_CSP + "; frame-ancestors 'none'"      # as an HTTP header (frame-ancestors is ignored in <meta>)
ASSETS = ("/iv-front.js", "/site.css", "/favicon.svg", "/robots.txt")
BRANDS = json.loads((HERE / "brands.json").read_text(encoding="utf-8"))["brands"]


def esc(s):
    return html.escape(str(s), quote=True)


# =====================================================================================
# Building blocks
# =====================================================================================

BASE_CSS = """
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;padding-bottom:40px;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;color:var(--ink)}
.iv-demo{position:fixed;left:0;right:0;bottom:0;z-index:99;padding:5px 12px;text-align:center;
font:12px/1.4 system-ui,sans-serif;color:#fff;background:rgba(20,20,28,.85);letter-spacing:.2px}
.iv-err{margin:0 0 14px;padding:9px 12px;border-radius:6px;background:#fdecea;color:#a3221b;font-size:14px}
.f{margin:0 0 14px}.f label{display:block;margin:0 0 5px;font-weight:600;font-size:14px}
.f input{width:100%;padding:10px 12px;font:inherit;border:1px solid #b9c0cb;border-radius:6px;background:#fff;color:#111}
button{font:inherit;cursor:pointer}.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.row{display:flex;gap:12px}.row>*{flex:1}a{color:inherit}.logo{display:inline-flex;align-items:center}
.status{font-weight:600}h2.first{margin-top:0}.cancel{margin-top:14px}
"""

# One small engine for every page: a valid form opens its data-next page (a plain GET, nothing attached),
# [data-logout] opens the first page. Values never leave the page. No focus() here: the script loads after the
# page, and moving the focus then could pull it out of a field the agent is already typing into (seen on tallyra:
# fields left empty when the focus watch stopped the fill) - the first input has the HTML autofocus instead.
ENGINE_JS = r"""
(function(){"use strict";
function luhn(d){var s=0,alt=false;for(var k=d.length-1;k>=0;k--){var n=+d[k];if(alt){n*=2;if(n>9)n-=9;}s+=n;alt=!alt;}return s%10===0;}
function check(f){var els=f.querySelectorAll("input");
 for(var k=0;k<els.length;k++){var el=els[k];if(el.type==="checkbox"||el.type==="hidden")continue;
  var v=(el.value||"").trim(),r=el.getAttribute("data-rule")||"";
  if(!v){if(el.hasAttribute("data-optional"))continue;return "Please fill in all required fields.";}
  if(r==="code"&&!/^[0-9]{6}$/.test(v.replace(/\s/g,"")))return "Enter the 6-digit code.";
  if(r==="email"&&!/^[^@\s]+@[^@\s]+$/.test(v))return "Enter a valid e-mail address.";
  if(r==="card"){var d=v.replace(/[\s-]/g,"");if(!/^[0-9]{12,19}$/.test(d)||!luhn(d))return "Check the card number.";}
  if(r==="exp"&&!/^(0[1-9]|1[0-2])\s?\/\s?[0-9]{2}$/.test(v))return "Enter the expiry date as MM/YY.";
  if(r==="mm"&&!/^(0?[1-9]|1[0-2])$/.test(v))return "Enter the expiry month (01-12).";
  if(r==="yy"&&!/^[0-9]{2}$/.test(v))return "Enter the expiry year as two digits.";
  if(r==="cvc"&&!/^[0-9]{3,4}$/.test(v))return "Enter the 3 or 4 digit security code.";}
 return "";}
[].forEach.call(document.querySelectorAll("form[data-next]"),function(f){
 f.addEventListener("submit",function(ev){ev.preventDefault();var msg=check(f),err=f.querySelector(".iv-err");
  if(msg){err.textContent=msg;err.hidden=false;return;}
  f.reset();err.hidden=true;window.location.assign(f.getAttribute("data-next"));});});
document.addEventListener("click",function(ev){var t=ev.target.closest("[data-logout],a[href='#']");if(!t)return;
 ev.preventDefault();if(t.hasAttribute("data-logout"))window.location.assign("/");});
})();
"""


def field(fid, label, typ="text", ac="", rule="", style="label", ph="", extra=""):
    """One input (id = name = fid). style: label (<label for>), ph (placeholder only), float (label after
    the input), term (terminal prompt: the label is the prompt text)."""
    attrs = ['id="%s"' % fid, 'name="%s"' % fid, 'type="%s"' % typ]
    if ac:
        attrs.append('autocomplete="%s"' % ac)
    if rule:
        attrs.append('data-rule="%s"' % rule)
        if rule in ("code", "card", "cvc", "mm", "yy"):
            attrs.append('inputmode="numeric"')
    if style == "ph":
        attrs.append('placeholder="%s"' % esc(label))
    elif ph:
        attrs.append('placeholder="%s"' % esc(ph))
    if extra:
        attrs.append(extra)
    inp = "<input %s>" % " ".join(attrs)
    if style == "ph":
        return '<div class="f">%s</div>' % inp
    if style == "float":
        return '<div class="f fl">%s<label for="%s">%s</label></div>' % (inp, fid, esc(label))
    if style == "term":
        return '<div class="tline"><label for="%s">%s</label>%s</div>' % (fid, esc(label), inp)
    return '<div class="f"><label for="%s">%s</label>%s</div>' % (fid, esc(label), inp)


def form(nxt, fields, button, before="", after=""):
    return ('<form novalidate data-next="%s"><p class="iv-err" role="alert" hidden></p>%s%s'
            '<button type="submit" class="go">%s</button>%s</form>') % (esc(nxt), before, "".join(fields), esc(button), after)


def step(heading, nxt, fields, button, sub="", before="", after=""):
    return "<h1>%s</h1>%s%s" % (esc(heading), '<p class="sub">%s</p>' % sub if sub else "",
                                form(nxt, fields, button, before, after))


def done(heading, body, logout="Sign out", sub=""):
    return ('<div class="done-head"><h1>%s</h1><button type="button" class="out" data-logout>%s</button></div>'
            '<p class="status" role="status">%s</p>%s%s') % (
        esc(heading), esc(logout), DONE_TEXT, '<p class="sub">%s</p>' % sub if sub else "", body)


def _svg_inline(s, height):
    s = s.replace(' xmlns="http://www.w3.org/2000/svg"', "", 1)
    return s.replace("<svg ", '<svg height="%d" ' % height, 1)


def svg(w, h, inner, label):
    return '<svg viewBox="0 0 %d %d" role="img" aria-label="%s">%s</svg>' % (w, h, esc(label), inner)


def mail_list(rows):
    return "".join('<li><b>%s</b><span>%s</span><time>%s</time></li>' % (esc(a), esc(b), esc(c)) for a, b, c in rows)


# =====================================================================================
# Sites
# =====================================================================================

class Front:
    """One fictional site: brand, pages (path -> (title, body)), CSS, and its catalog entry."""

    def __init__(self, label, kind, asks, entry, css, pages, catalog_pages, done_path, site_kind="login",
                 brand=None, name=None, colors=None, logo=None, mark=None, dark_header=False):
        b = BRANDS.get(brand or label, {})
        self.label, self.kind, self.asks, self.entry = label, kind, asks, entry
        self.name = name or b.get("name")
        c = colors or (b["color"], b["accent"], b["ink"])
        self.colors = c
        self.logo_svg = logo or (b.get("logo_dark_svg") if dark_header else b.get("logo_svg"))
        self.mark_svg = mark or b.get("mark_svg")
        self.css = ":root{--c:%s;--a:%s;--ink:%s}" % c + css
        self.pages = pages            # path -> (title, body html); "{logo}" in a body = the brand logo
        self.catalog_pages, self.done_path, self.site_kind = catalog_pages, done_path, site_kind
        self.host = label + ".localhost"
        self.start_path = "/"
        self.drain_posts = True       # the pages never post; anything posted anyway is never parsed

    def logo(self, height=34):
        return '<span class="logo">%s</span>' % _svg_inline(self.logo_svg, height)

    def favicon_svg(self):
        return self.mark_svg if "xmlns=" in self.mark_svg else \
            self.mark_svg.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" ', 1)

    def html(self, path="/"):
        title, body = self.pages[path]
        body = re.sub(r"<input (?![^>]*autofocus)", "<input autofocus ", body, count=1)   # focus set while parsing
        return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta http-equiv="Content-Security-Policy" content="%s">
<meta name="referrer" content="no-referrer">
<title>%s</title><link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/site.css"><script src="/iv-front.js" defer></script></head>
<body class="site-%s">
%s
<div class="iv-demo" role="note">%s</div>
</body></html>
""" % (META_CSP, esc(title), self.label, body.replace("{logo}", self.logo()), esc(FOOTER))

    def asset(self, path):
        """(content type, text) of a static file every page uses, or None."""
        if path == "/iv-front.js":
            return "text/javascript; charset=utf-8", ENGINE_JS
        if path == "/site.css":
            return "text/css; charset=utf-8", BASE_CSS + self.css
        if path == "/favicon.svg":
            return "image/svg+xml", self.favicon_svg()
        if path == "/robots.txt":
            return "text/plain; charset=utf-8", "User-agent: *\nDisallow: /\n"
        return None

    def handle(self, req):
        try:
            from . import sites
        except ImportError:
            import sites
        headers = [("Content-Security-Policy", CSP), ("X-Robots-Tag", "noindex, nofollow")]
        if req.method == "GET" and self.asset(req.path):
            ctype, text = self.asset(req.path)
            return sites.Response(body=text, headers=headers, content_type=ctype)
        path = req.path.rstrip("/") or "/"
        if path.endswith("/index.html"):
            path = path[:-len("/index.html")] or "/"
        if path not in self.pages:
            return sites.not_found()
        if req.method == "POST":       # only possible with a hand-made request: drained, never parsed
            return sites.Response(405, sites.plain_page("Not allowed"), [("Allow", "GET")])
        return sites.Response(body=self.html(path), headers=headers)

    def catalog_entry(self):
        pages = [{"path": p, "fields": dict(fields), "next": nxt} for p, fields, nxt in self.catalog_pages]
        entry = {"id": self.label.replace("-", "_"), "host": self.host, "kind": self.site_kind, "entry": self.entry,
                 "brand": self.name, "service": self.kind, "start": "/", "pages": pages, "done_path": self.done_path}
        if self.site_kind != "card":
            entry["done_text"] = DONE_TEXT
        if getattr(self, "lookalike_of", None):
            entry["lookalike_of"] = self.lookalike_of.replace("-", "_")
            del entry["entry"]
        return entry


# --- 1. Webmail (open-source webmail layout) -------------------------------------------
MAILWICK_CSS = """
body{background:linear-gradient(#e3e9f0,#cdd7e2);min-height:100vh}
.wrap{max-width:380px;margin:9vh auto 0;padding:0 16px}.top-logo{text-align:center;margin-bottom:18px}
.box{background:#fff;border:1px solid #b8c4d0;border-radius:4px;padding:26px 28px;box-shadow:0 2px 10px rgba(0,0,0,.08)}
h1{font-size:14px;font-weight:600;margin:0 0 16px;color:var(--c);text-transform:uppercase;letter-spacing:.8px}
.f{display:flex;align-items:center;gap:10px}.f label{width:90px;margin:0;font-weight:400;color:#556}
.f input{border-radius:3px;border-color:#a9b6c3;padding:7px 9px}
.go{display:block;margin:8px auto 0;padding:8px 30px;background:var(--c);border:0;color:#fff;border-radius:3px;font-weight:600}
.small{text-align:center;font-size:12px;color:#6b7785;margin-top:16px}
.app{position:fixed;inset:0 0 28px 0;display:grid;grid-template-columns:190px 330px 1fr;grid-template-rows:52px 1fr;background:#f4f6f8}
.app header{grid-column:1/-1;background:#fff;border-bottom:3px solid var(--c);display:flex;align-items:center;gap:14px;padding:0 14px}
.out{margin-left:auto;background:var(--c);color:#fff;border:0;border-radius:3px;padding:6px 14px;font-weight:600}
.folders{background:#e9eef3;padding:12px 0;margin:0;list-style:none}.folders li{padding:6px 18px}.folders li.on{background:#cfdbe7;font-weight:600}
.msgs{list-style:none;margin:0;padding:0;background:#fff;border-right:1px solid #d8dee5}
.msgs li{padding:10px 14px;border-bottom:1px solid #edf0f3;display:grid}.msgs li span{color:#5a6673;font-size:13px}
.msgs time{font-size:12px;color:#8a95a1}.read{padding:28px;color:#5a6673}.read h1{text-transform:none;font-size:20px;letter-spacing:0}
"""


def mailwick():
    login = """<div class="wrap"><div class="top-logo">{logo}</div><div class="box">%s</div>
<p class="small">Mailwick Webmail 4.2 &middot; mail for small teams</p></div>""" % step(
        "Login", "/mail", [field("_user", "Username", ac="username"), field("_pass", "Password", "password", "current-password")],
        "Login")
    inbox = mail_list([("Sam Rivers", "Team lunch on Friday?", "10:42"), ("Build robot", "Nightly report: 312 tests passed", "07:05"),
                       ("Office", "New coffee machine on floor 2", "Mon"), ("Alex Moreno", "Slides for the review", "Mon")])
    mail = """<div class="app"><header>{logo}<span class="status" role="status">%s</span>
<button type="button" class="out" data-logout>Logout</button></header>
<ul class="folders"><li class="on">Inbox (2)</li><li>Drafts</li><li>Sent</li><li>Junk</li><li>Trash</li></ul>
<ul class="msgs" aria-label="Messages">%s</ul><div class="read"><h1>Inbox</h1><p>Select a message to read it.</p></div></div>""" % (
        DONE_TEXT, inbox)
    return Front("mailwick", "Webmail", "user + password", "Mailwick", MAILWICK_CSS,
                 {"/": ("Mailwick Webmail :: Welcome", login), "/mail": ("Mailwick Webmail :: Inbox", mail)},
                 [("/", {"_user": "username", "_pass": "password"}, "/mail")], "/mail")


# --- 2. Big-tech account: e-mail -> password -> 2-step code ---------------------------------
ORBELLE_CSS = """
body{background:linear-gradient(160deg,#eef0fb,#f7f4ef)}
.card{max-width:420px;margin:7vh auto 0;background:#fff;border:1px solid #dcdff0;border-radius:12px;padding:32px 34px}
.card>.logo{margin-bottom:22px}
h1{font-size:24px;font-weight:600;margin:0 0 6px}.sub{margin:0 0 22px;color:#555b70;font-size:14px}
.f input{border-radius:6px;border-color:#b8bdd6}
.go{width:100%;margin-top:6px;padding:11px;border:0;border-radius:6px;background:var(--c);color:#fff;font-weight:600}
.alt{display:block;margin-top:16px;color:var(--c);font-size:14px;text-align:center}
.done-head{display:flex;align-items:center;justify-content:space-between}.done-head h1{margin:0}
.out{border:1px solid var(--c);background:#fff;border-radius:6px;padding:6px 14px;color:var(--c);font-weight:600}
.tiles{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:18px}.tiles div{background:#f4f5fb;border-radius:8px;padding:12px}
.tiles b{display:block}.tiles span{font-size:13px;color:#555b70}
"""


def orbelle():
    card = '<div class="card">{logo}%s</div>'
    s1 = step("Sign in to orbelle", "/password", [field("identifier", "E-mail address", "email", "username")], "Continue",
              sub="One orbelle Account for mail, photos and cloud storage.",
              after='<a class="alt" href="#">New here? Make an orbelle Account</a>')
    s2 = step("Your password", "/verify", [field("passwd", "Password", "password", "current-password")], "Sign in",
              after='<a class="alt" href="#" data-logout>Not you? Switch account</a>')
    s3 = step("Security check", "/account", [field("totpPin", "6-digit code", "text", "one-time-code", rule="code")],
              "Verify", sub="Open orbelle Guard on your phone and type the 6-digit code it shows.")
    s4 = done("Your orbelle Account", '<div class="tiles"><div><b>Profile</b><span>Name and photo</span></div>'
              '<div><b>Security</b><span>orbelle Guard is on</span></div><div><b>Devices</b><span>2 devices</span>'
              '</div><div><b>Storage</b><span>4.1 of 15 GB</span></div></div>')
    return Front("orbelle", "Big-tech account", "e-mail → password → 2-step code", "orbelle Account", ORBELLE_CSS,
                 {"/": ("orbelle Account - Sign in", card % s1), "/password": ("orbelle Account - Sign in", card % s2),
                  "/verify": ("orbelle Account - Security check", card % s3), "/account": ("orbelle Account", card % s4)},
                 [("/", {"identifier": "email"}, "/password"), ("/password", {"passwd": "password"}, "/verify"),
                  ("/verify", {"totpPin": "totp"}, "/account")], "/account")


# --- 3. Code hosting with 2FA (own logo) ---------------------------------------------------
FORGELOFT_CSS = """
body{background:#faf6f2}
.wrap{max-width:360px;margin:0 auto;padding:40px 16px}.wrap>.logo{display:flex;justify-content:center}
h1{text-align:center;font-size:23px;font-weight:600;margin:16px 0 18px;color:var(--c)}
.box{background:#fff;border:1px solid #e7d9cc;border-radius:12px;padding:22px;box-shadow:0 2px 10px rgba(124,45,18,.06)}
.f label{font-weight:600}.f input{padding:8px 10px;border-color:#dccbbb;border-radius:8px}
.go{width:100%;padding:9px;border:0;border-radius:8px;background:var(--c);color:#fff;font-weight:700}
.under{border:1px dashed #dccbbb;border-radius:12px;padding:14px;text-align:center;margin-top:16px;font-size:14px}
.under a{color:var(--c);font-weight:600}.hint{font-size:13px;color:#7a6a5d;text-align:center}
.top{background:#fff;border-bottom:3px solid var(--a);display:flex;align-items:center;gap:14px;padding:10px 20px}
.top .out{margin-left:auto;background:var(--c);border:0;color:#fff;border-radius:8px;padding:6px 14px}
.dash{max-width:760px;margin:24px auto;padding:0 16px}.dash h1{text-align:left;font-size:20px}
.repo{background:#fff;border:1px solid #e7d9cc;border-radius:10px;padding:12px 16px;margin-bottom:10px}
.repo b{color:var(--c)}.repo span{display:block;font-size:13px;color:#7a6a5d}
"""


def forgeloft():
    s1 = """<div class="wrap">{logo}<h1>Sign in to Forgeloft</h1><div class="box">%s</div>
<p class="under">New to Forgeloft? <a href="#">Create an account</a></p></div>""" % form(
        "/two-factor", [field("login", "Username or email address", ac="username"),
                        field("password", "Password", "password", "current-password")], "Sign in")
    s2 = """<div class="wrap">{logo}<h1>Two-factor authentication</h1><div class="box">%s</div>
<p class="under"><a href="#" data-logout>Cancel and sign in again</a></p></div>""" % form(
        "/dashboard", [field("app_otp", "Authentication code", ac="one-time-code", rule="code", ph="XXXXXX")], "Verify",
        after='<p class="hint">Open your two-factor authenticator (TOTP) app to view your authentication code.</p>')
    repos = "".join('<div class="repo"><b>%s</b><span>%s</span></div>' % r for r in [
        ("demo/telemetry-kit", "Small sensor logger · Updated 2 hours ago"),
        ("demo/dotfiles", "Shell and editor settings · Updated yesterday"),
        ("demo/pocket-ledger", "Budget tracker · Updated 5 days ago")])
    s3 = """<div class="top">{logo}<span class="status" role="status">%s</span>
<button type="button" class="out" data-logout>Sign out</button></div><div class="dash"><h1>Your repositories</h1>%s</div>""" % (
        DONE_TEXT, repos)
    return Front("forgeloft", "Code hosting", "user + password → 2FA code", "Forgeloft", FORGELOFT_CSS,
                 {"/": ("Sign in to Forgeloft · Forgeloft", s1), "/two-factor": ("Two-factor authentication · Forgeloft", s2),
                  "/dashboard": ("Dashboard · Forgeloft", s3)},
                 [("/", {"login": "username", "password": "password"}, "/two-factor"), ("/two-factor", {"app_otp": "totp"}, "/dashboard")],
                 "/dashboard")


# --- 4. Retail bank with a one-time passcode (own logo) ---------------------------------------
HARBOUR_CSS = """
body{background:#f3f0ea}
.top{background:var(--c);color:#fff;padding:14px 32px;display:flex;align-items:center;gap:12px}
.top b{font-family:Georgia,"Times New Roman",serif;font-size:22px;font-weight:400;letter-spacing:.4px}
.top nav{margin-left:auto;font-size:14px;opacity:.8;display:flex;gap:20px}.gold{height:4px;background:var(--a)}
.grid{max-width:900px;margin:40px auto;padding:0 16px;display:grid;grid-template-columns:400px 1fr;gap:40px}
.panel{background:#fff;padding:30px;border-top:4px solid var(--c);box-shadow:0 4px 18px rgba(13,43,82,.1)}
h1{font-family:Georgia,serif;font-weight:400;font-size:26px;margin:0 0 6px;color:var(--c)}.sub{color:#5b6475;margin:0 0 20px;font-size:14px}
.go{width:100%;padding:12px;background:var(--a);color:var(--c);border:0;font-weight:700;letter-spacing:.3px}
.aside h2{font-family:Georgia,serif;font-weight:400;color:var(--c)}.aside li{margin-bottom:8px}
.done-head{display:flex;align-items:center;justify-content:space-between}.done-head h1{margin:0}
.out{background:var(--c);color:#fff;border:0;padding:8px 18px}
table{width:100%;border-collapse:collapse;margin-top:12px}td{padding:10px 0;border-bottom:1px solid #e6e1d6}td.r{text-align:right;font-variant-numeric:tabular-nums}
"""


def harbourline():
    frame = """<div class="top">{logo}<nav><span>Personal</span><span>Business</span><span>Help</span></nav></div>
<div class="gold"></div><div class="grid"><div class="panel">%s</div><div class="aside"><h2>Banking safely</h2><ul>
<li>We will never ask for your full password by phone.</li><li>Check the address bar before you log on.</li>
<li>Lost your card? Freeze it in the app.</li></ul></div></div>"""
    s1 = step("Log on to Online Banking", "/passcode", [field("customerNumber", "Customer number", ac="username"),
                                                       field("password", "Online banking password", "password", "current-password")],
              "Log on", sub="Personal and business customers")
    s2 = step("Confirm it's you", "/accounts", [field("passcode", "One-time passcode", ac="one-time-code", rule="code")], "Continue",
              sub="Enter the 6-digit passcode shown in the Harbourline Secure app on your phone.",
              after='<p class="sub cancel"><a href="#" data-logout>Cancel</a></p>')
    rows = "".join('<tr><td>%s</td><td class="r">%s</td></tr>' % r for r in [
        ("Everyday Current Account •••• 4821", "£ 2,418.06"),
        ("Rainy Day Saver •••• 9930", "£ 7,150.00"),
        ("Harbourline Credit Card •••• 1177", "-£ 312.40")])
    s3 = done("Your accounts", "<table>%s</table>" % rows, "Log out", sub="Last log on today 08:14")
    return Front("harbourline", "Retail bank", "customer no. + password → one-time passcode", "Harbourline", HARBOUR_CSS,
                 {"/": ("Harbourline Bank - Online Banking", frame % s1), "/passcode": ("Harbourline Bank - Confirm it's you", frame % s2),
                  "/accounts": ("Harbourline Bank - Your accounts", frame % s3)},
                 [("/", {"customerNumber": "username", "password": "password"}, "/passcode"),
                  ("/passcode", {"passcode": "totp"}, "/accounts")], "/accounts", dark_header=True)


# --- 5. Government e-services portal -----------------------------------------------------------
CIVITAS_CSS = """
body{background:#f4f1ea}
.flag{height:5px;background:linear-gradient(90deg,var(--a),#e8d9a0,var(--a))}
.top{background:var(--c);color:#fff;padding:12px 30px;display:flex;align-items:center;gap:14px}.top span{opacity:.85;font-size:14px}
.wrap{max-width:560px;margin:28px auto;padding:28px 32px;background:#fff;border-radius:10px;box-shadow:0 2px 14px rgba(30,58,95,.1)}
.crumb{font-size:13px;color:#6b7280;margin:0 0 18px;letter-spacing:.3px;text-transform:uppercase}
h1{font-size:24px;font-family:Georgia,"Times New Roman",serif;font-weight:400;color:var(--c);margin:0 0 10px}
.sub{font-size:15px;color:#4b5563;margin:0 0 22px}
.f label{font-size:14px;color:var(--c)}.f input{border:1px solid #c9bfa8;border-radius:8px;background:#fffdf7}
.go{background:var(--c);color:#fff;border:0;border-radius:24px;padding:10px 28px;font-weight:600}
.iv-err{background:#fff4e5;color:#8a4b00;border:1px solid #f3c98b}
.hint{color:#6b7280;font-size:14px}.done-head{display:flex;align-items:center;justify-content:space-between}.done-head h1{margin:0}
.out{background:#fff;border:1px solid var(--c);color:var(--c);border-radius:24px;padding:6px 16px}
.tiles{display:grid;grid-template-columns:1fr 1fr;gap:12px}.tiles div{border-left:4px solid var(--a);background:#faf7ef;border-radius:6px;padding:12px}
"""


def civitas():
    frame = """<div class="flag"></div><div class="top">{logo}<span>Official public services portal</span></div>
<div class="wrap"><p class="crumb">Citizen account</p>%s</div>"""
    s1 = step("Sign in to State Services", "/confirm", [field("citizen_id", "Personal ID number", ac="username"),
                                                         field("password", "Password", "password", "current-password")],
              "Continue", sub="Use the ID number and password you registered with your CIVITAS citizen account.")
    s2 = step("Confirm your sign-in", "/services", [field("code", "Verification code", ac="one-time-code", rule="code")], "Sign in",
              sub="Open the CIVITAS Key app and enter the 6-digit verification code it shows.",
              after='<p class="hint"><a href="#" data-logout>Start again</a></p>')
    tiles = "".join("<div><b>%s</b><br><span class=hint>%s</span></div>" % t for t in [
        ("Income tax return", "Due 30 April"), ("Vehicle registration", "1 vehicle"),
        ("Residence certificate", "Request a copy"), ("Messages", "No new messages")])
    s3 = done("My State Services", '<div class="tiles">%s</div>' % tiles)
    return Front("civitas", "Government e-services", "ID number + password → code", "CIVITAS", CIVITAS_CSS,
                 {"/": ("Sign in - CIVITAS State Services", frame % s1), "/confirm": ("Confirm - CIVITAS State Services", frame % s2),
                  "/services": ("My State Services - CIVITAS", frame % s3)},
                 [("/", {"citizen_id": "username", "password": "password"}, "/confirm"), ("/confirm", {"code": "totp"}, "/services")],
                 "/services", dark_header=True)


# --- 6. University single sign-on ------------------------------------------------------------
BRINDLEWOOD_CSS = """
body{background:#efeae4}
.band{background:var(--c);color:#fff;padding:14px 30px;display:flex;align-items:center;gap:14px}.band span{font-size:13px;opacity:.85}
.box{max-width:420px;margin:42px auto;background:#fff;padding:30px;border:1px solid #d9d0c5}
h1{font-size:20px;margin:0 0 4px;color:var(--c)}.sub{margin:0 0 20px;font-size:14px;color:#6b625a}
.go{padding:9px 26px;background:var(--c);color:#fff;border:0;border-radius:3px;font-weight:600}
.help{font-size:13px;color:#6b625a;margin-top:18px;border-top:1px solid #eee5da;padding-top:12px}
.done-head{display:flex;justify-content:space-between;align-items:center}
.out{background:#fff;border:1px solid var(--c);color:var(--c);padding:6px 14px;border-radius:3px}
.course{padding:8px 0;border-bottom:1px solid #eee5da}
"""


def brindlewood():
    frame = '<div class="band">{logo}<span>Information Technology Services</span></div><div class="box">%s</div>'
    s1 = step("Sign in to Brindlewood Online", "/portal", [field("netid", "NetID", ac="username"),
                                                           field("password", "Password", "password", "current-password")],
              "Log in", sub="Enter your NetID and password to reach the student portal, library and e-learning.",
              after='<p class="help">Forgot your password? Visit the IT Service Desk, Library building, room 0.12.</p>')
    courses = "".join('<div class="course">%s</div>' % c for c in [
        "MATH 204 · Linear Algebra — assignment due Thursday", "CS 230 · Embedded Systems — lab 4 graded",
        "LIB · 2 books due next week"])
    s2 = done("Student portal", courses, "Log out")
    return Front("brindlewood", "University SSO", "NetID + password", "Brindlewood", BRINDLEWOOD_CSS,
                 {"/": ("Brindlewood University - Login", frame % s1), "/portal": ("Brindlewood University - Student portal", frame % s2)},
                 [("/", {"netid": "username", "password": "password"}, "/portal")], "/portal", dark_header=True)


# --- 7. Corporate intranet (telecom company) ----------------------------------------------------
TELVORA_CSS = """
body{background:#fff}
.split{display:grid;grid-template-columns:1.1fr 1fr;min-height:calc(100vh - 28px)}
.art{background:linear-gradient(135deg,var(--c),#073f45);color:#fff;padding:56px 48px;display:flex;flex-direction:column;justify-content:space-between}
.art p{font-size:22px;max-width:380px;opacity:.92}.art small{opacity:.8}
.form{padding:80px 56px;max-width:480px}
h1{font-size:26px;margin:0 0 6px}.sub{color:#666;margin:0 0 26px}
.f input{border:0;border-bottom:2px solid #bbb;border-radius:0;padding:8px 2px}.f input:focus{outline:0;border-color:var(--c)}
.go{background:var(--c);color:#fff;border:0;border-radius:4px;padding:11px 34px;font-weight:700}
.done-head{display:flex;align-items:center;justify-content:space-between}.out{background:#262626;color:#fff;border:0;border-radius:4px;padding:7px 16px}
.news{border-left:4px solid var(--c);padding:6px 12px;margin:12px 0;background:#eef8f8}
"""


def telvora():
    frame = """<div class="split"><div class="art">{logo}<p>Your network, your tools, your team &mdash; one sign-in for the whole company.</p>
<small>TELVORA Group · internal use</small></div><div class="form">%s</div></div>"""
    s1 = step("Employee sign-in", "/home", [field("email", "Corporate e-mail", "email", "username", rule="email"),
                                            field("password", "Password", "password", "current-password")],
              "Sign in", sub="TELVORA intranet — for employees and contractors")
    news = "".join('<div class="news">%s</div>' % n for n in [
        "Network rollout: 140 new 5G sites switched on this quarter", "Canteen menu for next week is online",
        "Reminder: annual security training closes on Friday"])
    s2 = done("TELVORA Intranet", news)
    return Front("telvora", "Corporate intranet (telecom)", "e-mail + password", "TELVORA", TELVORA_CSS,
                 {"/": ("TELVORA Intranet - Sign in", frame % s1), "/home": ("TELVORA Intranet - Home", frame % s2)},
                 [("/", {"email": "email", "password": "password"}, "/home")], "/home", dark_header=True)


# --- 8. Industrial vendor portal (identifier first) ----------------------------------------------
IRONVALE_CSS = """
body{background:#f2f4f5}
.top{background:#fff;border-bottom:1px solid #dde2e5;padding:14px 32px;display:flex;align-items:center;gap:18px}
.top span{color:#5a6670;font-size:14px;border-left:1px solid #cfd6db;padding-left:18px}
.hero{background:linear-gradient(90deg,#3b2a1a,var(--c));color:#fff;padding:28px 32px}.hero b{font-size:26px;font-weight:600}
.box{max-width:440px;margin:-12px auto 40px;background:#fff;padding:32px;box-shadow:0 2px 12px rgba(0,0,0,.1);position:relative}
h1{font-size:22px;font-weight:600;margin:0 0 6px}.sub{color:#5a6670;font-size:14px;margin:0 0 20px}
.f input{border-radius:0;border-color:#9aa5ad}.go{background:var(--c);border:0;color:#fff;padding:10px 28px;font-weight:600}
.alt{display:block;margin-top:16px;font-size:14px;color:var(--c)}
.done-head{display:flex;justify-content:space-between;align-items:center}.out{border:1px solid var(--c);background:#fff;color:var(--c);padding:7px 16px}
.cards{display:grid;grid-template-columns:1fr 1fr;gap:10px}.cards div{background:#f2f4f5;padding:12px;font-size:14px}
"""


def ironvale():
    frame = """<div class="top">{logo}<span>Supplier and customer portal</span></div><div class="hero"><b>Castings · Drives · Field service</b></div>
<div class="box">%s</div>"""
    s1 = step("Log in with your IRONVALE ID", "/password", [field("username", "E-mail address", "email", "username", rule="email")], "Next",
              sub="One account for support requests, the parts shop and training.", after='<a class="alt" href="#">Register for an IRONVALE ID</a>')
    s2 = step("Enter your password", "/dashboard", [field("password", "Password", "password", "current-password")], "Log in",
              after='<a class="alt" href="#" data-logout>Not you? Change account</a>')
    cards = "".join("<div><b>%s</b><br>%s</div>" % c for c in [
        ("Support requests", "1 open · controller firmware update"), ("Parts shop", "Order PO-4471 shipped"),
        ("Downloads", "Drive configurator 7.3"), ("Training", "Safety basics — module 2 of 5")])
    s3 = done("Supplier portal", '<div class="cards">%s</div>' % cards, "Log out")
    return Front("ironvale", "Industrial vendor portal", "e-mail → password", "IRONVALE", IRONVALE_CSS,
                 {"/": ("IRONVALE ID - Log in", frame % s1), "/password": ("IRONVALE ID - Password", frame % s2),
                  "/dashboard": ("IRONVALE Suppliers - Portal", frame % s3)},
                 [("/", {"username": "email"}, "/password"), ("/password", {"password": "password"}, "/dashboard")], "/dashboard")


# --- 9. Corporate webmail (split screen, placeholders only) ----------------------------------------
QUILLSTONE_CSS = """
body{background:#fff}
.split{display:grid;grid-template-columns:42% 1fr;min-height:calc(100vh - 28px)}
.left{background:var(--c);color:#fff;padding:48px;display:flex;flex-direction:column;gap:16px}
.right{padding:12vh 64px;max-width:520px}
h1{font-size:24px;font-weight:300;margin:0 0 22px}.f input{border:1px solid #888;border-radius:0;padding:8px}
.go{background:none;border:0;color:var(--c);font-size:18px;padding:6px 0;display:flex;align-items:center;gap:8px}
.go::before{content:"\\2192";display:inline-block;width:30px;height:30px;border:2px solid var(--c);border-radius:50%;text-align:center;line-height:26px}
.note{font-size:13px;color:#666;margin-top:26px}
.app{position:fixed;inset:0 0 28px 0;display:grid;grid-template-rows:50px 1fr;grid-template-columns:220px 1fr}
.app header{grid-column:1/-1;background:var(--c);color:#fff;display:flex;align-items:center;gap:14px;padding:0 14px}
.out{margin-left:auto;background:#fff;color:var(--c);border:0;padding:5px 12px}
.app nav{background:#f3f3f3;padding:14px}.app nav div{padding:5px 0}.app h1{font-size:18px;font-weight:600;margin:14px 18px}
.msgs{list-style:none;margin:0;padding:0}.msgs li{padding:10px 18px;border-bottom:1px solid #eee;display:grid}
.msgs span{color:#555;font-size:13px}.msgs time{font-size:12px;color:#888}
"""


def quillstone():
    s1 = """<div class="split"><div class="left">{logo}<span>Quillstone Engineering Ltd. — staff mail, calendar and contacts</span></div>
<div class="right"><h1>Sign in to Quillstone Mail</h1>%s
<p class="note">For security reasons, sign out and close the browser when you have finished.</p></div></div>""" % form(
        "/inbox", [field("username", "Domain\\user name", ac="username", ph="QUILLSTONE\\name"),
                   field("password", "Password", "password", "current-password")], "sign in")
    inbox = mail_list([("Facilities", "Car park resurfacing on Saturday", "09:31"), ("Project Office", "Bridge survey: schedule v3", "08:12"),
                       ("HR Team", "Holiday requests for December", "Yesterday")])
    s2 = """<div class="app"><header>{logo}<span class="status" role="status">%s</span>
<button type="button" class="out" data-logout>Sign out</button></header><nav><div><b>Inbox</b></div><div>Calendar</div>
<div>Contacts</div><div>Tasks</div></nav><div><h1>Inbox</h1><ul class="msgs" aria-label="Messages">%s</ul></div></div>""" % (DONE_TEXT, inbox)
    return Front("quillstone", "Corporate webmail", "domain\\user + password", "Quillstone Mail", QUILLSTONE_CSS,
                 {"/": ("Quillstone Mail", s1), "/inbox": ("Mail - Quillstone", s2)},
                 [("/", {"username": "username", "password": "password"}, "/inbox")], "/inbox", dark_header=True)


# --- 10. Cloud console: e-mail -> password -> MFA ---------------------------------------------------
CIRROVA_CSS = """
body{background:#eef0f3}
.top{background:#0b1f33;color:#fff;padding:10px 26px;display:flex;align-items:center;gap:10px}
.box{max-width:400px;margin:44px auto;background:#fff;border:1px solid #d5dbdb;border-radius:8px;padding:28px}
.wide .box{max-width:860px}
h1{font-size:22px;margin:0 0 6px}.sub{color:#545b64;font-size:14px;margin:0 0 18px}
.f input{border-radius:4px;border-color:#8d99a8}.go{width:100%;padding:9px;background:var(--c);border:0;border-radius:20px;color:#fff;font-weight:700}
.alt{display:block;margin-top:14px;font-size:13px;color:var(--c)}
.done-head{display:flex;justify-content:space-between;align-items:center}.done-head h1{margin:0}
.out{background:#fff;border:1px solid #545b64;border-radius:20px;padding:6px 16px}
.svc{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:12px}.svc div{border:1px solid #e1e4e8;border-radius:6px;padding:12px}
.svc b{display:block;color:var(--c)}.svc span{font-size:13px;color:#545b64}
"""


def cirrova():
    frame = '<div class="top">{logo}</div><div class="box">%s</div>'
    s1 = step("Sign in", "/password", [field("email", "Account e-mail address", "email", "username", rule="email")], "Next",
              sub="Sign in to the cirrova Console", after='<a class="alt" href="#">Create a new cirrova account</a>')
    s2 = step("Password", "/mfa", [field("password", "Password", "password", "current-password")], "Sign in",
              after='<a class="alt" href="#" data-logout>Sign in to a different account</a>')
    s3 = step("Multi-factor authentication", "/home", [field("mfaCode", "MFA code", ac="one-time-code", rule="code")], "Submit",
              sub="Enter the 6-digit code from your authenticator app.")
    svc = "".join("<div><b>%s</b><span>%s</span></div>" % s for s in [
        ("Compute", "4 instances running"), ("Object storage", "12 buckets"), ("Databases", "1 cluster"),
        ("Networking", "2 virtual networks"), ("Billing", "Free tier: 61% used"), ("Identity", "3 users")])
    s4 = done("Console home", '<div class="svc">%s</div>' % svc, sub="Region eu-north")
    return Front("cirrova", "Cloud console", "e-mail → password → MFA code", "cirrova Console", CIRROVA_CSS,
                 {"/": ("cirrova Console - Sign in", frame % s1), "/password": ("cirrova Console - Sign in", frame % s2),
                  "/mfa": ("cirrova Console - MFA", frame % s3),
                  "/home": ("cirrova Console - Home", '<div class="wide">%s</div>' % (frame % s4))},
                 [("/", {"email": "email"}, "/password"), ("/password", {"password": "password"}, "/mfa"),
                  ("/mfa", {"mfaCode": "totp"}, "/home")], "/home", dark_header=True)


# --- 11. Home router admin page ------------------------------------------------------------------
ROUTERRA_CSS = """
body{background:#1b2226;color:#e3e8ea}
.box{max-width:420px;margin:10vh auto 0;background:#263238;border:1px solid #37474f;border-radius:10px;padding:30px}
.model{margin-bottom:20px}.model span{display:block;font-size:12px;color:#90a4ae;margin-top:6px}
h1{font-size:18px;margin:0 0 4px}.sub{color:#90a4ae;font-size:13px;margin:0 0 18px}
.f label{color:#b0bec5;font-weight:500}.f input{background:#1b2226;border-color:#455a64;color:#fff;border-radius:4px}
.go{width:100%;padding:10px;border:0;border-radius:4px;background:var(--a);color:#10201a;font-weight:700}
.done-head{display:flex;justify-content:space-between;align-items:center}.out{background:#37474f;color:#fff;border:0;border-radius:4px;padding:6px 14px}
dl{display:grid;grid-template-columns:140px 1fr;gap:6px 10px;font-size:14px}dt{color:#90a4ae}.on{color:var(--a)}
.iv-err{background:#4a2020;color:#ffb4ab}
"""


def routerra():
    frame = '<div class="box"><div class="model">{logo}<span>Model RX-3000 · 192.168.40.1 · firmware 2.8.14</span></div>%s</div>'
    s1 = step("Router login", "/status", [field("username", "Username", ac="username"), field("password", "Password", "password", "current-password")],
              "Log in", sub="Enter the administrator password printed on the label under the router.")
    st = ('<dl><dt>Internet</dt><dd class="on">Connected</dd><dt>WAN address</dt><dd>203.0.113.24</dd>'
          '<dt>Wi-Fi 2.4 GHz</dt><dd>Routerra-7F21 · 6 clients</dd><dt>Wi-Fi 5 GHz</dt><dd>Routerra-7F21-5G · 3 clients</dd>'
          '<dt>Uptime</dt><dd>12 days 4 h</dd></dl>')
    s2 = done("Status", st, "Logout")
    return Front("routerra", "Router admin panel", "user + password", "Routerra", ROUTERRA_CSS,
                 {"/": ("Routerra Home Gateway - Login", frame % s1), "/status": ("Routerra Home Gateway - Status", frame % s2)},
                 [("/", {"username": "username", "password": "password"}, "/status")], "/status", dark_header=True)


# --- 12. Terminal in the browser: ssh password, then the key passphrase ----------------------------
TERMWELL_CSS = """
body{background:#2a2f36;color:#d7dde4}
.bar{display:flex;align-items:center;gap:10px;padding:10px 18px;background:#1d2127;font-size:14px}.bar span{color:#8b96a3}
.term{max-width:860px;margin:30px auto;background:#101418;border-radius:8px;box-shadow:0 8px 30px rgba(0,0,0,.4);overflow:hidden}
.term .dots{padding:8px 12px;background:#23282f}.term .dots i{display:inline-block;width:11px;height:11px;border-radius:50%;margin-right:6px;background:#5c6370}
.screen{padding:16px 18px;font:15px/1.55 "DejaVu Sans Mono","Liberation Mono",Menlo,Consolas,monospace;color:#c9d1d9;min-height:300px}
.screen h1{font:inherit;color:var(--a);margin:0}.screen p{margin:0;white-space:pre-wrap}
.tline{display:flex;gap:8px}.tline label{white-space:pre}.tline input{flex:1;background:transparent;border:0;color:#c9d1d9;font:inherit;padding:0;caret-color:var(--a)}
.tline input:focus{outline:0}.go{position:absolute;left:-9999px}.iv-err{background:none;color:#ff7b72;padding:0;margin:0}
.dim{color:#8b96a3}.ok{color:var(--a)}.done-head{display:flex;gap:12px;align-items:center}.status{font-weight:400;color:var(--a)}
.out{background:#23282f;border:1px solid #3b434d;color:#c9d1d9;border-radius:4px;padding:2px 12px;font:13px system-ui,sans-serif}
"""


def termwell():
    # Key passphrase first, then the server's 2FA prompt (PAM authenticator). Two different secrets of one entry
    # (password + TOTP), so one hotkey signs in; the agent never types the same password twice.
    frame = """<div class="bar">{logo}<span>browser SSH console</span></div>
<div class="term"><div class="dots"><i></i><i></i><i></i></div><div class="screen">%s</div></div>"""
    s1 = ('<h1>Connect to build-07</h1><p class="dim">termwell web console 3.1 — session opened in your browser</p>'
          '<p>$ ssh -i ~/.ssh/id_ed25519 demo@build-07.lab.internal</p>' +
          form("/verify", [field("passphrase", "Enter passphrase for key '/home/demo/.ssh/id_ed25519':", "password",
                                 "current-password", style="term")], "Enter"))
    s2 = ('<h1>Two-factor check on build-07</h1><p class="dim">Authenticated with partial success.</p>' +
          form("/shell", [field("code", "Verification code:", "text", "one-time-code", rule="code", style="term")], "Enter"))
    s3 = done("Signed in to build-07", '<p class="ok">Welcome to build-07 (Linux 6.8, 8 cores)</p>'
              '<p>Last login: Sat Nov 28 21:14 from 10.0.4.12</p><p>demo@build-07:~$ git pull</p>'
              '<p class="dim">Already up to date.</p><p>demo@build-07:~$ <span class="ok">_</span></p>', "Log out")
    return Front("termwell", "Terminal in the browser (ssh)", "ssh key passphrase \u2192 verification code", "termwell",
                 TERMWELL_CSS,
                 {"/": ("termwell - demo@build-07", frame % s1), "/verify": ("termwell - demo@build-07", frame % s2),
                  "/shell": ("termwell - demo@build-07", frame % s3)},
                 [("/", {"passphrase": "password"}, "/verify"), ("/verify", {"code": "totp"}, "/shell")], "/shell",
                 dark_header=True)


# --- 13 / 14. Payment checkouts --------------------------------------------------------------------
CHECKOUT_CSS = """
.grid{max-width:900px;margin:32px auto;padding:0 16px;display:grid;grid-template-columns:1fr 330px;gap:28px}
.order{padding:22px;border-radius:10px}.order table{width:100%;border-collapse:collapse;font-size:14px}
.order td{padding:7px 0}.order td.r{text-align:right}.order tr.t td{font-weight:700;border-top:1px solid rgba(0,0,0,.12);padding-top:12px}
.note{font-size:13px;opacity:.75;margin-top:12px}.done-head{display:flex;justify-content:space-between;align-items:center}.done-head h1{margin:0}
"""
ORDER = [("Wireless keyboard (demo item)", "39.00"), ("USB-C cable 1 m", "7.50"), ("Shipping", "4.90")]


def order_table(currency):
    rows = "".join('<tr><td>%s</td><td class="r">%s %s</td></tr>' % (esc(a), currency, b) for a, b in ORDER)
    total = "%.2f" % sum(float(b) for _, b in ORDER)
    return '<table>%s<tr class="t"><td>Total</td><td class="r">%s %s</td></tr></table>' % (rows, currency, total), total


PAYWICK_CSS = CHECKOUT_CSS + """
body{background:#f6f5fb}.top{display:flex;align-items:center;gap:10px;padding:14px 32px;background:#fff;border-bottom:1px solid #e6e3f2}
.top span{margin-left:auto;font-size:13px;color:#6c6889}
.pay{background:#fff;border-radius:12px;padding:28px;box-shadow:0 4px 20px rgba(91,63,209,.08)}
h1{font-size:22px;margin:0 0 4px}.sub{color:#6c6889;font-size:14px;margin:0 0 18px}
.f input{border-radius:8px;border-color:#cfcbe3}.go{width:100%;padding:12px;border:0;border-radius:8px;background:var(--c);color:#fff;font-weight:700;font-size:16px}
.order{background:#ece9fb}.out{background:#fff;border:1px solid var(--c);color:var(--c);border-radius:8px;padding:7px 14px}
"""


def paywick():
    table, total = order_table("€")
    frame = """<div class="top">{logo}<span>Secure checkout · Lindenleaf store</span></div>
<div class="grid"><div class="pay">%s</div><aside class="order" aria-label="Order summary"><h2 class="first">Order summary</h2>%s
<p class="note">Order LL-20931 · fictional store</p></aside></div>"""
    s1 = step("Pay by card", "/done", [field("cardholder", "Name on card", ac="cc-name"),
                                       field("cardnumber", "Card number", ac="cc-number", rule="card"),
                                       '<div class="row">%s%s</div>' % (field("exp-date", "Expiry date (MM/YY)", ac="cc-exp", rule="exp", ph="MM/YY"),
                                                                       field("cvc", "Security code (CVV)", ac="cc-csc", rule="cvc", ph="3 digits"))],
              "Pay € " + total, sub="Demo checkout of the Lindenleaf store. Use the test card 4111 1111 1111 1111; nothing is charged.")
    s2 = ('<div class="done-head"><h1>Payment approved</h1><button type="button" class="out" data-logout>Back to checkout</button></div>'
          '<p role="status">Paid € %s (demo: nothing is charged). A receipt would now go to your e-mail.</p>' % total)
    return Front("paywick", "Payment checkout A", "card: name, number, MM/YY; security code by the owner", "Test Visa", PAYWICK_CSS,
                 {"/": ("paywick - Checkout", frame % (s1, table)), "/done": ("paywick - Payment approved", frame % (s2, table))},
                 [("/", {"cardholder": "cc_name", "cardnumber": "cc_number", "exp-date": "cc_exp", "cvc": "empty"}, "/done")],
                 "/done", site_kind="card")


TALLYRA_CSS = CHECKOUT_CSS + """
body{background:#fbf1f6}.top{background:#fff;border-bottom:3px solid var(--c);padding:12px 32px;display:flex;align-items:center;gap:10px}
.steps{margin-left:auto;font-size:13px;color:#6b4a5a}
.pay{background:#fff;border:1px solid #f1cfe0;padding:26px}
h1{font-size:20px;margin:0 0 14px}.sub{font-size:13px;color:#6b4a5a;margin:0 0 16px}
.f label{font-weight:500;font-size:13px;text-transform:uppercase;letter-spacing:.5px;color:#6b4a5a}
.f input{border-radius:2px;border-color:#e2b6cb}.exp{display:flex;gap:12px;align-items:flex-end}.exp .f{flex:1}
.go{padding:11px 30px;border:0;background:var(--c);color:#fff;font-weight:700}
.order{background:#fff;border:1px solid #f1cfe0}.out{background:var(--c);color:#fff;border:0;padding:7px 14px}
"""


def tallyra():
    table, total = order_table("£")
    frame = """<div class="top">{logo}<span class="steps">Basket &rsaquo; Delivery &rsaquo; <u>Payment</u></span></div>
<div class="grid"><div class="pay">%s</div><aside class="order" aria-label="Order summary"><h2 class="first">Your basket</h2>%s
<p class="note">Pebble &amp; Pine Outfitters · fictional store</p></aside></div>"""
    s1 = step("Card details", "/done", [field("card-number", "Card number", ac="cc-number", rule="card"),
                                        '<div class="exp">%s%s%s</div>' % (
                                            field("exp-month", "Expiry month (MM)", ac="cc-exp-month", rule="mm", ph="MM", extra='maxlength="2"'),
                                            field("exp-year", "Expiry year (YY)", ac="cc-exp-year", rule="yy", ph="YY", extra='maxlength="2"'),
                                            field("cvv", "Security code (CVV)", "password", "cc-csc", rule="cvc", extra='maxlength="4"')),
                                        field("holder", "Cardholder name", ac="cc-name")],
              "Complete order", sub="Tallyra Pay processes this payment for Pebble &amp; Pine Outfitters (demo). Test card only.")
    s2 = ('<div class="done-head"><h1>Order complete</h1><button type="button" class="out" data-logout>Back to checkout</button></div>'
          '<p role="status">Thank you! £ %s was paid (demo: nothing is charged).</p>' % total)
    return Front("tallyra", "Payment checkout B", "card: number, MM + YY, name; masked security code by the owner", "Test Visa", TALLYRA_CSS,
                 {"/": ("Tallyra Pay - Payment", frame % (s1, table)), "/done": ("Tallyra Pay - Order complete", frame % (s2, table))},
                 [("/", {"card-number": "cc_number", "exp-month": "cc_exp_month", "exp-year": "cc_exp_year", "cvv": "empty",
                         "holder": "cc_name"}, "/done")], "/done", site_kind="card")


# --- 15. VPN portal: user, password and code on one page --------------------------------------------
TUNNELRY_CSS = """
body{background:radial-gradient(circle at 30% 20%,#3d4d63,#111827);color:#e8eef6;min-height:100vh}
.box{max-width:420px;margin:9vh auto 0;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.14);border-radius:12px;padding:32px}
.brand{margin-bottom:18px}.brand span{display:block;font-size:12px;color:#9fb3c8;margin-top:4px}
h1{font-size:18px;margin:0 0 4px}.sub{font-size:13px;color:#9fb3c8;margin:0 0 18px}
.f label{color:#c7d4e2;font-weight:500}.f input{background:#111827;border-color:#475569;color:#fff}
.go{width:100%;padding:11px;border:0;border-radius:6px;background:var(--a);color:#111827;font-weight:700}
.done-head{display:flex;justify-content:space-between;align-items:center}.done-head h1{margin:0}.out{background:#c0392b;color:#fff;border:0;border-radius:6px;padding:6px 14px}
dl{display:grid;grid-template-columns:130px 1fr;gap:6px;font-size:14px}dt{color:#9fb3c8}.on{color:#7ee0a1}
.iv-err{background:#4a2020;color:#ffb4ab}
"""


def tunnelry():
    frame = '<div class="box"><div class="brand">{logo}<span>Secure access portal</span></div>%s</div>'
    s1 = step("Secure access sign-in", "/connected", [field("username", "Username", ac="username"),
                                                       field("password", "Password", "password", "current-password"),
                                                       field("token", "One-time code (authenticator app)", ac="one-time-code", rule="code")],
              "Connect", sub="Realm: Staff · enter the 6-digit code from your authenticator app")
    st = ('<dl><dt>Status</dt><dd class="on">Connected</dd><dt>Tunnel address</dt><dd>10.66.0.23</dd>'
          '<dt>Gateway</dt><dd>gw-eu-2</dd><dt>Session</dt><dd>expires in 10 h</dd></dl>')
    s2 = done("Connected", st, "Log out", sub="Full tunnel")
    return Front("tunnelry", "VPN portal", "user + password + code on one page", "Tunnelry VPN", TUNNELRY_CSS,
                 {"/": ("Tunnelry VPN - Sign in", frame % s1), "/connected": ("Tunnelry VPN - Connected", frame % s2)},
                 [("/", {"username": "username", "password": "password", "token": "totp"}, "/connected")], "/connected",
                 dark_header=True)


# --- 16. Shop account with an address form ------------------------------------------------------------
MARKETTA_CSS = """
body{background:#f7f5ec}
.top{background:#fff;border-bottom:3px solid var(--a);padding:10px 30px;display:flex;align-items:center;gap:10px}
.top nav{margin-left:auto;display:flex;gap:18px;font-size:14px}
.box{max-width:520px;margin:36px auto;background:#fff;border:1px solid #e6dfc4;border-radius:10px;padding:28px}
h1{font-size:22px;margin:0 0 4px}.sub{color:#6d6a58;font-size:14px;margin:0 0 18px}
.f input{border-radius:6px;border-color:#d6cfae}.go{padding:10px 26px;border:0;border-radius:20px;background:var(--c);color:#fff;font-weight:700}
.done-head{display:flex;justify-content:space-between;align-items:center}.done-head h1{margin:0}
.out{background:#fff;border:1px solid var(--c);color:var(--c);border-radius:20px;padding:6px 14px}
.act{display:inline-block;margin:10px 8px 0 0;padding:9px 18px;border-radius:20px;background:var(--c);color:#fff;text-decoration:none}
.ord{border-bottom:1px solid #eee7cf;padding:8px 0;font-size:14px}.cancel{margin-left:12px;font-size:14px}
"""


def marketta():
    frame = '<div class="top">{logo}<nav><span>Groceries</span><span>Home</span><span>Offers</span></nav></div><div class="box">%s</div>'
    s1 = step("Sign in", "/account", [field("email", "E-mail", "email", "username", rule="email"),
                                      field("password", "Password", "password", "current-password")],
              "Sign in", sub="Welcome back to marketta — groceries and home goods")
    orders = "".join('<div class="ord">%s</div>' % o for o in [
        "Order MK-55120 · delivered 21 Nov · £ 46.20", "Order MK-54988 · delivered 14 Nov · £ 18.75"])
    s2 = done("Your account", orders + '<a class="act" href="/address">Add a delivery address</a>')
    addr = step("Add a delivery address", "/address/saved",
                ['<div class="row">%s%s</div>' % (field("given-name", "First name", ac="given-name"),
                                                  field("family-name", "Last name", ac="family-name")),
                 field("street", "Street address", ac="address-line1"),
                 '<div class="row">%s%s</div>' % (field("city", "Town or city", ac="address-level2"),
                                                  field("postcode", "Postcode", ac="postal-code")),
                 field("country", "Country", ac="country-name"), field("phone", "Phone number (optional)", "tel", "tel", extra="data-optional")],
                "Save address", sub="We deliver Monday to Saturday.", after='<a class="cancel" href="/account">Cancel</a>')
    saved = ('<div class="done-head"><h1>Address saved</h1><button type="button" class="out" data-logout>Sign out</button></div>'
             '<p role="status">Your delivery address was saved (demo: nothing is stored).</p>'
             '<a class="act" href="/account">Back to your account</a>')
    return Front("marketta", "Shop account + address form", "e-mail + password, then an address", "marketta", MARKETTA_CSS,
                 {"/": ("marketta - Sign in", frame % s1), "/account": ("marketta - Your account", frame % s2),
                  "/address": ("marketta - Add a delivery address", frame % addr),
                  "/address/saved": ("marketta - Address saved", frame % saved)},
                 [("/", {"email": "email", "password": "password"}, "/account")], "/account")


FRONTS = [mailwick(), orbelle(), forgeloft(), harbourline(), civitas(), brindlewood(), telvora(), ironvale(), quillstone(),
          cirrova(), routerra(), termwell(), paywick(), tallyra(), tunnelry(), marketta()]


def lookalike(original, label):
    """A copy of a front on another host (phishing demo): the device must refuse to type there. No vault entry."""
    fr = {f.label: f for f in FRONTS}[original]
    twin = Front(label, fr.kind + " (look-alike)", "look-alike of %s.localhost: BLOCKED" % original, None, "", fr.pages,
                 fr.catalog_pages, fr.done_path, fr.site_kind, name=fr.name, colors=fr.colors, logo=fr.logo_svg,
                 mark=fr.mark_svg)
    twin.css = fr.css
    twin.lookalike_of = original
    return twin


LOOKALIKES = [lookalike("orbelle", "orbelle-account"), lookalike("harbourline", "harbourline-secure")]
BY_HOST = {fr.host: fr for fr in FRONTS + LOOKALIKES}
CATALOG = [fr.catalog_entry() for fr in FRONTS + LOOKALIKES]
# Not a sign-in: the address fill on marketta (identity entry "Personal"), for an extra e2e case.
ADDRESS_FORM = {"host": "marketta.localhost", "path": "/address", "entry": "Personal", "next": "/address/saved",
                "fields": {"given-name": "given_name", "family-name": "family_name", "street": "street", "city": "city",
                           "postcode": "postal_code", "country": "country", "phone": "phone"}}


def sites():
    """host -> site object, for demo/sites.SITES."""
    return dict(BY_HOST)


def index_links():
    return [(fr.host, "/", "%s — %s (%s)" % (fr.name, fr.kind, fr.asks)) for fr in FRONTS + LOOKALIKES]


def export(out_dir):
    out = pathlib.Path(out_dir)
    for fr in FRONTS + LOOKALIKES:
        for path in fr.pages:
            d = out / fr.label / path.strip("/")
            d.mkdir(parents=True, exist_ok=True)
            (d / "index.html").write_text(fr.html(path), encoding="utf-8")
        for name in ASSETS:
            (out / fr.label / name.lstrip("/")).write_text(fr.asset(name)[1], encoding="utf-8")
    return [fr.label for fr in FRONTS + LOOKALIKES]


def main(argv=None):
    ap = argparse.ArgumentParser(description="InkVault demo fronts (fictional sign-in pages)")
    ap.add_argument("--export", metavar="DIR", help="write DIR/<label>/.../index.html for static hosting")
    ap.add_argument("--list", action="store_true", help="list the sites")
    args = ap.parse_args(argv)
    if args.export:
        for label in export(args.export):
            print("%s/%s/" % (args.export, label))
    else:
        for fr in FRONTS + LOOKALIKES:
            print("%-12s %-24s %-30s %s" % (fr.label, fr.name, fr.kind, fr.asks))
    return 0


if __name__ == "__main__":
    sys.exit(main())
