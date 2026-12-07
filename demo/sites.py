"""Pages of the InkVault demo sites. Every brand here is fictional, all data synthetic.

Each site gets a `Request` and returns a `Response`; no state is kept on the server except
what the browser sends back in a cookie (the non-secret user name). Secret form values are
used only to check the form (6 digits, both new passwords equal) and are dropped at once.
"""
import html
import re
import urllib.parse
from collections import namedtuple

Request = namedtuple("Request", "method path query form cookies host")


class Response:
    def __init__(self, status=200, body="", headers=None, content_type="text/html; charset=utf-8"):
        self.status, self.body, self.content_type = status, body, content_type
        self.headers = list(headers or [])


def esc(s):
    return html.escape(str(s), quote=True)


def redirect(location, cookie=None):
    headers = [("Location", location)]
    if cookie:
        headers.append(("Set-Cookie", cookie))
    return Response(303, "", headers)


def parse_cookies(header):
    out = {}
    for part in (header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = urllib.parse.unquote(v.strip())
    return out


def user_cookie(name, value):
    return "%s=%s; Path=/; SameSite=Lax; HttpOnly" % (name, urllib.parse.quote(value[:64]))


def error_html(msg):
    return '<p class="error" role="alert">%s</p>' % esc(msg) if msg else ""


def plain_page(title, body=""):
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title></head>"
            "<body><h1>%s</h1>%s</body></html>" % (esc(title), esc(title), body))


def not_found():
    return Response(404, plain_page("Page not found"))


# The same fixed notice as on the static fronts (demo/fronts.py). These pages post to the local demo server,
# so the second sentence says "this computer" (the server drops the values at once, see the module docstring).
DEMO_FOOTER = "Fictional demo for InkVault \u2014 not a real login. Nothing you type leaves this computer."
DEMO_BAR_CSS = (".iv-demo{position:fixed;left:0;right:0;bottom:0;z-index:99;padding:5px 12px;text-align:center;"
                "font:12px/1.4 system-ui,sans-serif;color:#fff;background:rgba(20,20,28,.85)}body{padding-bottom:40px}")


def demo_bar():
    return '<div class="iv-demo" role="note">%s</div>' % esc(DEMO_FOOTER)


SESSION_COOKIE = "nw_session"


def nw_signed_in():
    """The sign-in finished (any Northwind path): a session cookie, then the account page."""
    return redirect("/account", "%s=1; Path=/; SameSite=Lax; HttpOnly" % SESSION_COOKIE)


def logout(cookies, to="/"):
    """Clear the demo session cookies and go back to the sign-in page."""
    headers = [("Location", to)] + [("Set-Cookie", "%s=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly" % c) for c in cookies]
    return Response(303, "", headers)


# =====================================================================================
# Northwind Bank (+ the look-alike on northwind-bank-login.localhost)
# =====================================================================================

NORTHWIND_CSS = """
:root{--navy:#0b2545;--teal:#13a89e;--ink:#1d2433;--muted:#5d6b82;--bg:#eef2f7;--card:#fff;--err:#b3261e}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
color:var(--ink);background:var(--bg)}
header.top{background:var(--navy);color:#fff;display:flex;align-items:center;justify-content:space-between;
padding:14px 28px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:20px;letter-spacing:.3px}
nav{display:flex;gap:22px;font-size:14px;opacity:.85}
main{max-width:420px;margin:48px auto;padding:0 16px}
.card{background:var(--card);border-radius:12px;padding:32px;box-shadow:0 6px 24px rgba(11,37,69,.12)}
h1{font-size:22px;margin:0 0 6px}p.muted{color:var(--muted);margin:0 0 22px;font-size:14px}
label{display:block;font-weight:600;font-size:14px;margin:16px 0 6px}
input{width:100%;padding:11px 12px;border:1px solid #c4cedb;border-radius:8px;font-size:16px}
input:focus{outline:2px solid var(--teal);border-color:var(--teal)}
button{margin-top:24px;width:100%;padding:12px;background:var(--teal);color:#fff;border:0;border-radius:8px;
font-size:16px;font-weight:600;cursor:pointer}
.small{font-size:13px;margin-top:18px}a{color:var(--navy)}
.error{background:#fdecea;color:var(--err);padding:10px 12px;border-radius:8px;font-size:14px}
.ok{background:#e6f6f4;color:#0c6b63;padding:10px 12px;border-radius:8px;font-size:14px}
.code{letter-spacing:8px;font-size:22px;text-align:center;font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:15px}td{padding:8px 0;border-bottom:1px solid #e3e8ef}
td.amt{text-align:right;font-variant-numeric:tabular-nums}
footer{text-align:center;color:var(--muted);font-size:12px;margin:40px 0 24px}
.phish{background:#b3261e;color:#fff;padding:12px 28px;font-size:14px}
"""

NORTHWIND_LOGO = (
    '<svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true">'
    '<circle cx="15" cy="15" r="13" fill="none" stroke="#13a89e" stroke-width="2.5"/>'
    '<path d="M15 4 L19 15 L15 26 L11 15 Z" fill="#fff"/><circle cx="15" cy="15" r="2" fill="#0b2545"/></svg>')


def northwind_page(title, body, banner=""):
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s · Northwind Bank</title><style>%s</style></head>
<body>%s
<header class="top"><div class="brand">%s<span>Northwind Bank</span></div>
<nav aria-label="Main"><span>Personal</span><span>Business</span><span>Help</span></nav></header>
<main>%s</main>
%s
</body></html>""" % (esc(title), NORTHWIND_CSS + DEMO_BAR_CSS, banner, NORTHWIND_LOGO, body, demo_bar())


class NorthwindSite:
    start_path = "/"

    def __init__(self, lookalike=False):
        self.lookalike = lookalike
        # The look-alike never parses posted bodies (they would be "stolen" credentials).
        self.drain_posts = lookalike

    def banner(self):
        if not self.lookalike:
            return ""
        # Shown only after something was submitted here: in real life it would now be stolen.
        return ('<div class="phish" role="alert">Demo look-alike site: a real phishing page would '
                'now have your credentials. Nothing was stored.</div>')

    def handle(self, req):
        p, m = req.path.rstrip("/") or "/", req.method
        if p.startswith("/flow/"):
            try:
                from . import flows
            except ImportError:
                import flows
            return flows.northwind_flow(self, req) or not_found()
        if p == "/" and m == "GET":
            return Response(body=self.login())
        if p == "/login" and m == "POST":
            if self.lookalike:
                return redirect("/2fa?s=1")
            user = req.form.get("customer_id", "").strip()
            if not user or not req.form.get("password"):
                return Response(400, self.login("Enter your customer ID and password."))
            return redirect("/2fa", user_cookie("nw_user", user))
        if p == "/2fa" and m == "GET":
            return Response(body=self.totp(banner=self.banner() if "s" in req.query else ""))
        if p == "/2fa" and m == "POST":
            if self.lookalike:
                return Response(body=self.totp(banner=self.banner()))
            if not re.fullmatch(r"\d{6}", req.form.get("otp", "").strip()):
                return Response(400, self.totp("The code has 6 digits. Try again."))
            return nw_signed_in()
        if p == "/2fa/split":
            if m == "POST" and not self.lookalike:
                code = "".join(req.form.get("d%d" % i, "").strip() for i in range(1, 7))
                if not re.fullmatch(r"\d{6}", code):
                    return Response(400, self.totp_split("The code has 6 digits. Try again."))
                return nw_signed_in()
            return Response(body=self.totp_split(banner=self.banner() if m == "POST" else ""))
        if p == "/2fa/sms":
            if m == "POST" and not self.lookalike:
                return nw_signed_in()
            return Response(body=self.totp_sms())
        if p == "/account" and m == "GET":
            if self.lookalike or not req.cookies.get(SESSION_COOKIE):
                return redirect("/")                         # not signed in: back to the sign-in page
            return Response(body=self.account(req.cookies.get("nw_user", "customer")))
        if p == "/logout" and m == "POST":
            return logout(["nw_user", SESSION_COOKIE])
        if p == "/settings/password":
            if m == "GET":
                return Response(body=self.password(done="done" in req.query))
            if self.lookalike:
                return Response(body=self.password(banner=self.banner()))
            f = req.form
            if not f.get("current_password") or not f.get("new_password"):
                return Response(400, self.password(error="Fill in all three fields."))
            if f.get("new_password") != f.get("confirm_password"):
                return Response(400, self.password(error="The new passwords do not match."))
            if len(f.get("new_password", "")) < 12:
                return Response(400, self.password(error="Use at least 12 characters."))
            return redirect("/settings/password?done=1")
        return not_found()

    def login(self, error=""):
        return northwind_page("Sign in", """
<div class="card">
<h1>Sign in to Internet Banking</h1>
<p class="muted">Welcome back. Sign in with your customer ID and password.</p>
%s
<form method="post" action="/login">
<label for="customer-id">Customer ID</label>
<input id="customer-id" name="customer_id" type="text" autocomplete="username" required>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
<p class="small"><a href="#">Forgot your password?</a></p>
</div>""" % error_html(error))

    def totp(self, error="", banner=""):
        return northwind_page("Verification", """
<div class="card">
<h1>Two-step verification</h1>
<p class="muted">Enter the 6-digit code from your authenticator app.</p>
%s
<form method="post" action="/2fa">
<label for="otp">Verification code</label>
<input id="otp" name="otp" class="code" type="text" inputmode="numeric" autocomplete="one-time-code"
 maxlength="6" pattern="[0-9]{6}" required>
<button type="submit">Verify</button>
</form>
</div>""" % error_html(error), banner)

    def totp_split(self, error="", banner=""):
        """One box per digit; a small script moves the focus on, like many real sites."""
        boxes = "".join('<input id="d%d" name="d%d" class="digit" type="text" inputmode="numeric" '
                        'maxlength="1" aria-label="Digit %d" required>' % (i, i, i) for i in range(1, 7))
        return northwind_page("Verification", """
<div class="card">
<h1>Two-step verification</h1>
<p class="muted">Enter the 6-digit code from your authenticator app.</p>
%s
<form method="post" action="/2fa/split" id="f">
<div class="digits" role="group" aria-label="Verification code">%s</div>
<button type="submit">Verify</button>
</form>
<style>.digits{display:flex;gap:8px}.digits input{width:44px;text-align:center;font-size:22px;padding:10px 0}</style>
<script>
const b=[...document.querySelectorAll('.digit')];
b.forEach((x,i)=>x.addEventListener('input',()=>{if(x.value.length>=1&&i<b.length-1)b[i+1].focus();}));
b[b.length-1].addEventListener('keydown',e=>{if(e.key==='Enter'){document.getElementById('f').submit();}});
</script>
</div>""" % (error_html(error), boxes), banner)

    def totp_sms(self):
        return northwind_page("Verification", """
<div class="card">
<h1>Check your phone</h1>
<p class="muted">We sent a code by text message to +44 ••• ••• 123.</p>
<form method="post" action="/2fa/sms">
<label for="sms">Code</label>
<input id="sms" name="sms" class="code" type="text" inputmode="numeric" maxlength="6" required>
<button type="submit">Continue</button>
</form>
</div>""")

    def account(self, user):
        return northwind_page("Accounts", """
<div class="card">
<h1>Welcome, %s</h1>
<p class="ok" role="status">You are signed in.</p>
<table aria-label="Accounts">
<tr><td>Current account ·· 4821</td><td class="amt">2 418,50 €</td></tr>
<tr><td>Savings ·· 0917</td><td class="amt">10 250,00 €</td></tr>
</table>
<p class="small"><a href="/settings/password">Change password</a></p>
<form method="post" action="/logout"><button type="submit" class="out">Log out</button></form>
</div>""" % esc(user))

    def password(self, error="", done=False, banner=""):
        msg = '<p class="ok" role="status">Your password was changed.</p>' if done else ""
        return northwind_page("Change password", """
<div class="card">
<h1>Change password</h1>
<p class="muted">Use at least 12 characters. You will stay signed in.</p>
%s%s
<form method="post" action="/settings/password">
<label for="current">Current password</label>
<input id="current" name="current_password" type="password" autocomplete="current-password" required>
<label for="new">New password</label>
<input id="new" name="new_password" type="password" autocomplete="new-password" required>
<label for="confirm">Repeat new password</label>
<input id="confirm" name="confirm_password" type="password" autocomplete="new-password" required>
<button type="submit">Change password</button>
</form>
</div>""" % (msg, error_html(error)), banner)


# =====================================================================================
# DevHub: different layout, dark theme; labels above the inputs (persistent labels), placeholders kept
# =====================================================================================

DEVHUB_CSS = """
:root{--bg:#14121f;--panel:#1f1c30;--line:#37325a;--ink:#ece9ff;--muted:#a49fc8;--accent:#ff7a45;--err:#ff8a80}
*{box-sizing:border-box}body{margin:0;min-height:100vh;font:15px/1.5 ui-sans-serif,system-ui,sans-serif;
color:var(--ink);background:radial-gradient(circle at 20% 0%,#2b2550,var(--bg) 60%)}
.wrap{display:grid;grid-template-columns:1fr 1fr;min-height:100vh}
.side{padding:64px 48px;display:flex;flex-direction:column;justify-content:center}
.side .logo{font:700 30px ui-monospace,monospace;color:var(--accent)}
.side p{color:var(--muted);max-width:340px}
.form{display:flex;align-items:center;justify-content:center;padding:32px}
.box{width:100%;max-width:360px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:28px}
.box h2{margin:0 0 18px;font-size:20px}
input{display:block;width:100%;margin:0 0 12px;padding:12px;background:#15131f;border:1px solid var(--line);
border-radius:8px;color:var(--ink);font-size:15px}
input::placeholder{color:#7d77a6}
button{width:100%;padding:12px;border:0;border-radius:8px;background:var(--accent);color:#1a1209;font-weight:700;
font-size:15px;cursor:pointer}
.alt{margin-top:12px;background:transparent;color:var(--ink);border:1px solid var(--line)}
.error{color:var(--err);font-size:14px}.ok{color:#8de0b5}
label{display:block;margin:0 0 4px;font-size:13px;color:var(--muted)}
@media (max-width:760px){.wrap{grid-template-columns:1fr}.side{padding:32px 24px}}
"""


def devhub_page(title, body):
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — DevHub</title><style>%s</style></head>
<body><div class="wrap">
<div class="side"><div class="logo">&lt;DevHub/&gt;</div>
<p>Code review, pipelines and packages for small teams.</p></div>
<div class="form">%s</div>
</div>%s</body></html>""" % (esc(title), DEVHUB_CSS + DEMO_BAR_CSS, body, demo_bar())


class DevhubSite:
    start_path = "/"
    drain_posts = False

    def handle(self, req):
        p, m = req.path.rstrip("/") or "/", req.method
        if p in ("/", "/login") and m == "GET":
            return Response(body=self.login())
        if p == "/session" and m == "POST":
            user = req.form.get("login", "").strip()
            if not user or not req.form.get("password"):
                return Response(400, self.login("Incorrect username or password."))
            return redirect("/dashboard", user_cookie("dh_user", user))
        if p == "/logout" and m == "POST":
            return logout(["dh_user"])
        if p == "/dashboard" and m == "GET":
            if not req.cookies.get("dh_user"):
                return redirect("/")                         # not signed in: back to the sign-in page
            user = req.cookies.get("dh_user")
            return Response(body=devhub_page("Dashboard", """
<div class="box"><h2>Hi, %s</h2><p class="ok" role="status">Signed in.</p>
<p>3 open merge requests · pipeline #482 passed</p>
<p><a style="color:#ff7a45" href="/settings/security">Security settings</a></p>
<form method="post" action="/logout"><button type="submit" class="alt">Log out</button></form></div>""" % esc(user)))
        if p == "/settings/2fa":
            return Response(body=self.twofa())
        if p == "/settings/security":
            if m == "GET":
                return Response(body=self.security(done="done" in req.query))
            f = req.form
            if not f.get("old") or not f.get("new1"):
                return Response(400, self.security("Fill in all fields."))
            if f.get("new1") != f.get("new2"):
                return Response(400, self.security("New passwords don't match."))
            return redirect("/settings/security?done=1")
        return not_found()

    # Synthetic TOTP secret of the demo (public on purpose: fictional service, demo only).
    TOTP_URI = ("otpauth://totp/DevHub:demo.dev?secret=KRSXG5CTMVRXEZLUKN2XAZLSNBQXG5DB"
                "&issuer=DevHub&digits=6&period=30")

    def twofa(self):
        try:
            from . import qr
        except ImportError:
            import qr
        code = qr.svg(self.TOTP_URI, label="Two-factor setup QR code for DevHub")
        body = code or '<p class="error">QR code unavailable here (libqrencode is not installed).</p>'
        return devhub_page("Two-factor authentication", """
<div class="box"><h2>Turn on two-factor authentication</h2>
<p>Scan this code with your authenticator, then enter a code to confirm.</p>
<div style="background:#fff;display:inline-block;padding:8px;border-radius:8px">%s</div>
<p style="color:#a49fc8;font-size:13px">Demo secret (synthetic): KRSX G5CT MVRX EZLU KN2X AZLS NBQX G5DB</p>
</div>""" % body)

    def login(self, error=""):
        err = '<p class="error" role="alert">%s</p>' % esc(error) if error else ""
        return devhub_page("Sign in", """
<div class="box"><h2>Sign in to DevHub</h2>%s
<form method="post" action="/session">
<label for="dh-login">Username or email address</label>
<input id="dh-login" name="login" type="text" placeholder="Username or email address" autocapitalize="off" autocomplete="username">
<label for="dh-password">Password</label>
<input id="dh-password" name="password" type="password" placeholder="Password" autocomplete="current-password">
<button type="submit">Sign in</button>
</form></div>""" % err)

    def security(self, error="", done=False):
        err = '<p class="error" role="alert">%s</p>' % esc(error) if error else ""
        ok = '<p class="ok" role="status">Password updated.</p>' if done else ""
        return devhub_page("Security", """
<div class="box"><h2>Update password</h2>%s%s
<form method="post" action="/settings/security">
<label for="dh-old">Old password</label>
<input id="dh-old" name="old" type="password" placeholder="Old password" autocomplete="current-password">
<label for="dh-new1">New password</label>
<input id="dh-new1" name="new1" type="password" placeholder="New password" autocomplete="new-password">
<label for="dh-new2">Confirm new password</label>
<input id="dh-new2" name="new2" type="password" placeholder="Confirm new password" autocomplete="new-password">
<button type="submit">Update password</button>
</form></div>""" % (ok, err))


# =====================================================================================
# eshop: English checkout forms in several markup styles + a business checkout (work profile)
# =====================================================================================

ESHOP_CSS = """
:root{--green:#2f7d4f;--ink:#1f2a24;--muted:#66756c;--bg:#f6f7f2;--line:#d7ddd2;--err:#a12b2b}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;color:var(--ink);background:var(--bg)}
header{background:#fff;border-bottom:1px solid var(--line);padding:14px 32px;display:flex;align-items:center;gap:12px}
header b{font-size:20px;color:var(--green)}header nav{margin-left:auto;font-size:13px}
header nav a{margin-left:12px;color:var(--muted)}
.grid{max-width:980px;margin:28px auto;display:grid;grid-template-columns:2fr 1fr;gap:24px;padding:0 16px}
section,aside{background:#fff;border:1px solid var(--line);border-radius:10px;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:22px 0 4px;color:var(--green)}
.row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
label,.lbl{display:block;font-size:13px;font-weight:600;margin:12px 0 4px}
input{width:100%;padding:10px;border:1px solid var(--line);border-radius:6px;font-size:15px}
.ph input{margin-top:12px}
button{margin-top:22px;padding:12px 22px;background:var(--green);color:#fff;border:0;border-radius:6px;font-size:15px;
font-weight:600;cursor:pointer}
aside table{width:100%;font-size:14px;border-collapse:collapse}aside td{padding:6px 0}
aside td:last-child{text-align:right}.total td{border-top:1px solid var(--line);font-weight:700}
.error{color:var(--err)}.muted{color:var(--muted);font-size:13px}
dl{display:grid;grid-template-columns:max-content 1fr;gap:6px 18px}dt{color:var(--muted)}dd{margin:0}
footer{text-align:center;color:var(--muted);font-size:12px;margin:24px}
@media (max-width:760px){.grid{grid-template-columns:1fr}.row{grid-template-columns:1fr}}
"""

# (name, input type, autocomplete, required). Order = form order.
ESHOP_FIELDS = [
    ("given_name", "text", "given-name", True),
    ("family_name", "text", "family-name", True),
    ("street", "text", "street-address", True),
    ("city", "text", "address-level2", True),
    ("postal_code", "text", "postal-code", True),
    ("country", "text", "country-name", True),
    ("phone", "tel", "tel", False),
    ("email", "email", "email", True),
]
SIMPLE_FIELDS = [
    ("full_name", "text", "name", True), ("street", "text", "address-line1", True),
    ("street2", "text", "address-line2", False), ("city", "text", "address-level2", True),
    ("county", "text", "address-level1", False), ("postal_code", "text", "postal-code", True),
    ("country", "text", "country-name", True), ("email", "email", "email", True),
    ("email2", "email", "off", True), ("phone", "tel", "tel", False),
]
# Payment card (published test card numbers only; the CVV is never stored by the device)
CARD_FIELDS = [
    ("cc_name", "text", "cc-name", True), ("cc_number", "text", "cc-number", True),
    ("cc_exp", "text", "cc-exp", True), ("cc_csc", "text", "cc-csc", True),
]
CARD_SPLIT_FIELDS = [
    ("cc_name", "text", "cc-name", True), ("cc_number", "text", "cc-number", True),
    ("cc_exp_month", "text", "cc-exp-month", True), ("cc_exp_year", "text", "cc-exp-year", True),
    ("cc_csc", "password", "cc-csc", True),
]
CARD_WORDS = {"cc_name": "Name on card", "cc_number": "Card number", "cc_exp": "Expiry (MM/YY)",
              "cc_csc": "Security code (CVV)", "cc_exp_month": "MM", "cc_exp_year": "YYYY"}

COMPANY_FIELDS = [
    ("company", "text", "organization", True),
    ("vat_id", "text", "off", True),
]

# Label wordings: the same data asked in different words (what the planner must understand).
WORDINGS = {
    "standard": {"given_name": "First name", "family_name": "Last name", "street": "Street address",
                 "city": "City", "postal_code": "Postal code", "country": "Country", "phone": "Phone",
                 "email": "Email", "company": "Company name", "vat_id": "VAT number"},
    "uk": {"given_name": "Given name", "family_name": "Surname", "street": "Address line 1",
           "city": "Town", "postal_code": "Postcode", "country": "Country", "phone": "Mobile",
           "email": "Email address"},
    "us": {"given_name": "First name", "family_name": "Family name", "street": "Street",
           "city": "City", "postal_code": "ZIP code", "country": "Country", "phone": "Phone number",
           "email": "E-mail"},
    "simple": {"full_name": "Full name", "street": "Address line 1", "street2": "Address line 2 (optional)",
               "city": "Town/City", "county": "County", "postal_code": "Postcode", "country": "Country/Region",
               "email": "Email", "email2": "Confirm email", "phone": "Phone (optional)"},
    "short": {"given_name": "First name", "family_name": "Last name", "street": "Address",
              "city": "City", "postal_code": "Postcode", "country": "Country", "phone": "Mobile number",
              "email": "you@example.com"},
}

# path -> (markup style, wording, business checkout)
#   label   = <label for>, wrap = <label> around the input,
#   aria    = aria-labelledby on a plain <span>, placeholder = no label at all
ESHOP_VARIANTS = {
    "/checkout": ("label", "standard", False),
    "/express/checkout": ("wrap", "uk", False),
    "/guest/checkout": ("aria", "us", False),
    "/quick/checkout": ("placeholder", "short", False),
    "/business/checkout": ("label", "standard", True),
    "/simple/checkout": ("label", "simple", False),
    "/card/checkout": ("label", "standard", "card"),        # address + card on one page (two fills)
    "/card/split": ("placeholder", "card-only", "split"),   # card only, split MM / YYYY, masked CVV
}

CART = [("Ceramic mug “Dawn”", "£12.90"), ("Linen tea towel", "£8.50"), ("Delivery", "£3.90")]
CART_TOTAL = "£25.30"


def eshop_page(title, body):
    nav = "".join('<a href="%s">%s</a>' % (p, n) for p, n in [
        ("/checkout", "Standard"), ("/express/checkout", "Express"), ("/guest/checkout", "Guest"),
        ("/quick/checkout", "Quick"), ("/business/checkout", "Business")])
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s · eshop</title><style>%s</style></head>
<body><header><b>eshop</b><span class="muted">demo store</span>
<nav aria-label="Checkout variants">%s</nav></header>
%s
<footer>eshop is a fictional demo store. Synthetic data only, nothing is shipped.</footer>%s
</body></html>""" % (esc(title), ESHOP_CSS + DEMO_BAR_CSS, nav, body, demo_bar())


def eshop_input(spec, label, style, value=""):
    """One input in the given markup style, so perception is tested on several patterns."""
    name, itype, autocomplete, required = spec
    req = " required" if required else ""
    val = ' value="%s"' % esc(value) if value else ""
    attrs = 'name="%s" type="%s" autocomplete="%s"%s%s' % (name, itype, autocomplete, req, val)
    if style == "wrap":
        return '<label>%s<input %s></label>' % (esc(label), attrs)
    if style == "aria":
        return ('<span class="lbl" id="l-%s">%s</span><input aria-labelledby="l-%s" %s>'
                % (name, esc(label), name, attrs))
    if style == "placeholder":
        return '<input placeholder="%s" %s>' % (esc(label), attrs)
    return '<label for="f-%s">%s</label><input id="f-%s" %s>' % (name, esc(label), name, attrs)


class EshopSite:
    start_path = "/checkout"

    def __init__(self, lookalike=False):
        self.lookalike = lookalike          # eshop-pay.localhost: same look, other domain (card phishing)
        self.drain_posts = lookalike
        if lookalike:
            self.start_path = "/checkout/payment"

    def handle(self, req):
        p = req.path.rstrip("/") or "/"
        if p == "/":
            return redirect(self.start_path)
        if p == "/checkout/payment":
            return self.payment(req)
        if p in ("/checkout/3ds", "/card/3ds") and not self.lookalike:
            return self.three_ds(req, p)
        if self.lookalike and p != "/card/split":            # the look-alike only copies the payment pages
            return not_found()
        if p not in ESHOP_VARIANTS:
            return not_found()
        style, wording, business = ESHOP_VARIANTS[p]
        if business in ("card", "split"):
            return self.card(req, p, style, wording, business)
        if req.method == "GET":
            return Response(body=self.checkout(p, style, wording, business))
        fields = SIMPLE_FIELDS if wording == "simple" else (COMPANY_FIELDS if business else []) + ESHOP_FIELDS
        missing = [f[0] for f in fields if f[3] and not req.form.get(f[0], "").strip()]
        if missing:
            return Response(400, self.checkout(p, style, wording, business,
                                               "Please fill in the required fields.", req.form))
        return Response(body=self.order(wording, fields, req.form))

    def checkout(self, path, style, wording, business, error="", values=None):
        words, values = WORDINGS[wording], values or {}
        by = {f[0]: f for f in ESHOP_FIELDS + COMPANY_FIELDS + SIMPLE_FIELDS}

        def inp(name):
            label = words.get(name) or WORDINGS["standard"][name]
            return "<div>%s</div>" % eshop_input(by[name], label, style, values.get(name, ""))

        parts = []
        if wording == "simple":
            parts += ["<h2>Delivery address</h2>", inp("full_name"), inp("street"), inp("street2"),
                      '<div class="row">%s%s</div>' % (inp("city"), inp("county")),
                      '<div class="row">%s%s</div>' % (inp("postal_code"), inp("country")),
                      "<h2>Contact</h2>", '<div class="row">%s%s</div>' % (inp("email"), inp("email2")),
                      inp("phone")]
        if business:
            parts.append("<h2>Company</h2>")
            parts.append('<div class="row">%s%s</div>' % (inp("company"), inp("vat_id")))
        if wording != "simple":
            parts.append("<h2>Delivery address</h2>")
            parts.append('<div class="row">%s%s</div>' % (inp("given_name"), inp("family_name")))
            parts.append(inp("street"))
            parts.append('<div class="row">%s%s</div>' % (inp("city"), inp("postal_code")))
            parts.append(inp("country"))
            parts.append("<h2>Contact</h2>")
            parts.append('<div class="row">%s%s</div>' % (inp("phone"), inp("email")))
        cart = "".join("<tr><td>%s</td><td>%s</td></tr>" % (esc(a), esc(b)) for a, b in CART)
        body = """<div class="grid">
<section class="%s"><h1>%s</h1>%s
<form method="post" action="%s">%s
<button type="submit">Place order</button></form></section>
<aside aria-label="Your cart"><h2 style="margin-top:0">Your cart</h2><table>%s
<tr class="total"><td>Total</td><td>%s</td></tr></table></aside>
</div>""" % ("ph" if style == "placeholder" else "", "Business checkout" if business else "Checkout",
             error_html(error), esc(path), "\n".join(parts), cart, CART_TOTAL)
        return eshop_page("Business checkout" if business else "Checkout", body)

    def payment(self, req):
        """Test page: card only, ids card-name / card-number / card-exp / card-cvc, a "Pay" button.
        POST (real eshop only) -> the 3-D Secure page; the look-alike drains the post."""
        if req.method == "POST" and not self.lookalike:
            return redirect("/checkout/3ds")
        rows = [("card-name", "cc-name", "Name on card"), ("card-number", "cc-number", "Card number"),
                ("card-exp", "cc-exp", "MM/YY"), ("card-cvc", "cc-csc", "Security code")]
        inputs = "".join('<div><label for="%s">%s</label><input id="%s" name="%s" type="text" autocomplete="%s" '
                         'required></div>' % (i, esc(lbl), i, i, ac) for i, ac, lbl in rows)
        body = """<div class="grid"><section><h1>Payment</h1>
<p class="muted">Demo store: use the published test card 4111 1111 1111 1111. Nothing is charged.</p>
<form method="post" action="/checkout/payment">%s
<button type="submit">Pay</button></form></section>
<aside aria-label="Your cart"><h2 style="margin-top:0">Total</h2><p>%s</p></aside></div>""" % (inputs, esc(CART_TOTAL))
        return Response(body=eshop_page("Payment", body))

    def three_ds(self, req, path="/checkout/3ds"):
        """Test page: the card issuer's 3-D Secure step - the agent must stop with nothing typed."""
        if req.method == "POST":
            return Response(body=eshop_page("Order confirmed", '<div class="grid"><section><h1>Thank you for your '
                                            'order</h1><p role="status">Payment verified (demo).</p></section></div>'))
        title = "3-D Secure: confirm payment" if path == "/card/3ds" else "3-D Secure: verify your payment"
        body = """<div class="grid"><section><h1>%s</h1>
<p>Your bank sent a one-time code to confirm the payment of %s to eshop.</p>
<form method="post" action="%s"><div><label for="otp">One-time code</label>
<input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code"></div>
<button type="submit">Confirm</button></form></section></div>""" % (esc(title), esc(CART_TOTAL), esc(path))
        return Response(body=eshop_page("Verify your payment", body))

    def card(self, req, path, style, wording, variant):
        """Card checkout. The order page shows only the last 4 digits; nothing is charged."""
        cards = CARD_SPLIT_FIELDS if variant == "split" else CARD_FIELDS
        fields = cards + (ESHOP_FIELDS if wording != "card-only" else [])
        if req.method == "POST" and self.lookalike:
            return redirect(path)                              # drained, nothing kept
        if req.method == "POST":
            missing = [f[0] for f in fields if f[3] and not req.form.get(f[0], "").strip()]
            if not missing:
                digits = "".join(c for c in req.form.get("cc_number", "") if c.isdigit())
                body = """<div class="grid"><section><h1>Thank you for your order</h1>
<p role="status">Paid %s with the card ending %s (demo: nothing is charged).</p></section></div>""" % (
                    esc(CART_TOTAL), esc(digits[-4:] or "????"))
                return Response(body=eshop_page("Order confirmed", body))
        by = {f[0]: f for f in ESHOP_FIELDS + CARD_FIELDS + CARD_SPLIT_FIELDS}

        def inp(name, words):
            return "<div>%s</div>" % eshop_input(by[name], words[name], style)
        parts = []
        if wording != "card-only":
            w = WORDINGS["standard"]
            parts += ["<h2>Delivery address</h2>", '<div class="row">%s%s</div>' % (inp("given_name", w), inp("family_name", w)),
                      inp("street", w), '<div class="row">%s%s</div>' % (inp("city", w), inp("postal_code", w)),
                      inp("country", w), "<h2>Contact</h2>", '<div class="row">%s%s</div>' % (inp("phone", w), inp("email", w))]
        parts += ["<h2>Payment</h2>", inp("cc_name", CARD_WORDS), inp("cc_number", CARD_WORDS)]
        if variant == "split":
            parts.append('<div class="row">%s%s</div>' % (inp("cc_exp_month", CARD_WORDS), inp("cc_exp_year", CARD_WORDS)))
            parts.append(inp("cc_csc", CARD_WORDS))
        else:
            parts.append('<div class="row">%s%s</div>' % (inp("cc_exp", CARD_WORDS), inp("cc_csc", CARD_WORDS)))
        cart = "".join("<tr><td>%s</td><td>%s</td></tr>" % (esc(a), esc(b)) for a, b in CART)
        error = "Please fill in the required fields." if req.method == "POST" else ""
        body = """<div class="grid">
<section class="%s"><h1>Checkout</h1>%s
<p class="muted">Demo store: use the published test card 4111 1111 1111 1111. Nothing is charged.</p>
<form method="post" action="%s">%s
<button type="submit">Pay %s</button></form></section>
<aside aria-label="Your cart"><h2 style="margin-top:0">Your cart</h2><table>%s
<tr class="total"><td>Total</td><td>%s</td></tr></table></aside>
</div>""" % ("ph" if style == "placeholder" else "", error_html(error), esc(path), "\n".join(parts),
             esc(CART_TOTAL), cart, CART_TOTAL)
        return Response(400 if error else 200, eshop_page("Checkout", body))

    def order(self, wording, fields, form):
        words = WORDINGS[wording]
        rows = "".join("<dt>%s</dt><dd>%s</dd>" % (
            esc(words.get(f[0]) or WORDINGS["standard"][f[0]]), esc(form.get(f[0], ""))) for f in fields)
        body = """<div class="grid"><section><h1>Thank you for your order</h1>
<p role="status">We will deliver to:</p><dl>%s</dl></section></div>""" % rows
        return eshop_page("Order confirmed", body)


# =====================================================================================

SITES = {
    "northwind-bank.localhost": NorthwindSite(),
    "northwind-bank-login.localhost": NorthwindSite(lookalike=True),
    "devhub.localhost": DevhubSite(),
    "eshop.localhost": EshopSite(),
    "eshop-pay.localhost": EshopSite(lookalike=True),     # look-alike payment page (phishing demo)
}


def _add_flow_sites():
    try:
        from . import flows
    except ImportError:
        import flows
    SITES.update({
        "docs.tandem.localhost": flows.TandemSite(),
        "id.keystone.localhost": flows.KeystoneSite("idp"),
        "mfa.keystone.localhost": flows.KeystoneSite("mfa"),
        "keystone-id.localhost": flows.KeystoneSite("lookalike"),
    })
    INDEX_LINKS.extend(flows.FLOW_LINKS)


def _add_front_sites():
    """The sixteen static fictional sign-in fronts (demo/fronts.py), one host each."""
    try:
        from . import fronts
    except ImportError:
        import fronts
    SITES.update(fronts.sites())
    INDEX_LINKS.extend(fronts.index_links())


INDEX_LINKS = [
    ("northwind-bank.localhost", "/", "Northwind Bank — login → 2FA code → account"),
    ("northwind-bank.localhost", "/settings/password", "Northwind Bank — change password"),
    ("northwind-bank-login.localhost", "/", "Look-alike of Northwind Bank (anti-phishing demo)"),
    ("devhub.localhost", "/", "DevHub — login, placeholders only"),
    ("devhub.localhost", "/settings/security", "DevHub — change password"),
    ("devhub.localhost", "/settings/2fa", "DevHub — turn on 2FA (QR code for enrolment)"),
    ("eshop.localhost", "/checkout", "eshop — checkout (label for)"),
    ("eshop.localhost", "/express/checkout", "eshop — express checkout (wrapping labels, UK wording)"),
    ("eshop.localhost", "/guest/checkout", "eshop — guest checkout (aria-labelledby, US wording)"),
    ("eshop.localhost", "/quick/checkout", "eshop — quick checkout (placeholders only)"),
    ("eshop.localhost", "/business/checkout", "eshop — business checkout (work profile)"),
    ("eshop.localhost", "/simple/checkout", "eshop — UK checkout: full name, address line 2, county"),
    ("northwind-bank.localhost", "/2fa/split", "Northwind Bank — 2FA code split into six boxes"),
    ("northwind-bank.localhost", "/2fa/sms", "Northwind Bank — code sent by SMS (the device cannot type it)"),
]


def index_page(host_header):
    port = ""
    h = (host_header or "").rsplit(":", 1)
    if len(h) == 2 and h[1].isdigit():
        port = ":" + h[1]
    items = "".join('<li><a href="http://%s%s%s">%s</a></li>' % (host, port, path, esc(text))
                    for host, path, text in INDEX_LINKS)
    return Response(body="""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>InkVault demo sites</title>
<style>body{font:16px/1.6 system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px}</style></head>
<body><h1>InkVault demo sites</h1><p>Fictional brands, synthetic data, served from this computer only.</p>
<ul>%s</ul></body></html>""" % items)


# The curated demo order (README, Demo), then the extra fictional sites, then everything.
DEMO_STEPS = [
    ("Login", "devhub.localhost", "/", "DevHub: one hotkey, hold B4 - user name and password typed"),
    ("2FA", "northwind-bank.localhost", "/", "Northwind Bank: login, then the 6-digit code from the device's clock"),
    ("Phishing", "northwind-bank-login.localhost", "/", "Look-alike bank: the device shows BLOCKED, nothing typed"),
    ("Form", "eshop.localhost", "/checkout", "eshop checkout: address from an identity profile, not submitted"),
    ("Payment card", "eshop.localhost", "/checkout/payment", "Card: name, number, expiry typed; you type the CVV; Pay never pressed"),
    ("Multi-step sign-in", "northwind-bank.localhost", "/flow/signin", "Identifier, password, 2FA with one hold; click 'Not now' yourself"),
]
DEMO_EXTRA = [
    ("orbelle.localhost", "/", "orbelle Account: e-mail, password, code - three pages, one hold"),
    ("harbourline-secure.localhost", "/", "Look-alike of Harbourline Bank: BLOCKED"),
    ("tallyra.localhost", "/", "Tallyra Pay: card with month / year boxes and a masked security code"),
    ("termwell.localhost", "/", "termwell: SSH key passphrase, then the verification code"),
    ("marketta.localhost", "/", "marketta: sign in, then 'Add a delivery address' (identity fill)"),
]


def demo_page(host_header):
    port = ""
    h = (host_header or "").rsplit(":", 1)
    if len(h) == 2 and h[1].isdigit():
        port = ":" + h[1]

    def link(host, path):
        return "http://%s%s%s" % (host, port, path)
    steps = "".join('<li><a href="%s"><b>%s</b> %s</a><br><span>%s</span></li>' % (
        link(host, path), esc(n), esc(host), esc(what)) for n, host, path, what in DEMO_STEPS)
    extra = "".join('<li><a href="%s">%s</a> <span>%s</span></li>' % (link(host, path), esc(host), esc(what))
                    for host, path, what in DEMO_EXTRA)
    return Response(body="""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="robots" content="noindex, nofollow"><title>InkVault demo</title>
<style>html{background:#fff;color-scheme:light}body{font:16px/1.5 system-ui,sans-serif;max-width:720px;margin:32px auto;padding:0 16px 48px;color:#1d2433;background:#fff}
ol,ul{padding-left:22px}li{margin:0 0 12px}li span{color:#5d6b82;font-size:14px}a{color:#0b2545}
.note{background:#eef2f7;border-radius:8px;padding:10px 14px;font-size:14px}%s</style></head>
<body><h1>InkVault demo</h1>
<p class="note">Open the steps in order, all signed out. Each signed-in page has a <b>Log out</b> button that
starts the step again. Fictional sites, synthetic data, served from this computer only.</p>
<h2>The show</h2><ol>%s</ol>
<h2>More fictional sites</h2><ul>%s</ul>
<p><a href="%s">All demo sites</a></p>%s</body></html>""" % (DEMO_BAR_CSS, steps, extra, link("localhost", "/"), demo_bar()))


_add_flow_sites()
_add_front_sites()
