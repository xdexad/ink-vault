#!/usr/bin/env python3
"""A WebAuthn test site on http://localhost (runs on the computer with the device and the test browser).

The page registers a passkey (resident key required, user verification preferred, attestation "none") and
then signs in with it without a credential list (a discoverable login), all on page load. The server side is
python-fido2's Fido2Server: it checks the origin, the challenge, the signatures and the flags. When the login
is done (or fails) the script prints one line "@@RESULT <json>" and exits.

    python3 host/e2e/webauthn_site.py [--port 8793] [--timeout 120]
    firefox http://localhost:8793/

Nothing secret passes here: the passkey's private key never leaves the device.
"""
import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from fido2.server import Fido2Server
from fido2.webauthn import PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity

PAGE = """<!doctype html><meta charset="utf-8"><title>InkVault passkey test</title>
<body style="font: 16px sans-serif; margin: 2em"><h1>InkVault passkey test</h1><pre id="log"></pre>
<script>
const log = (t) => { document.getElementById("log").textContent += t + "\\n"; };
const post = (p, b) => fetch(p, {method: "POST", body: JSON.stringify(b || {})}).then((r) => r.json());
async function run() {
  try {
    log("registering a passkey: hold B4 on InkVault");
    const ro = await post("/register/begin");
    const cred = await navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(ro.publicKey)});
    const rr = await post("/register/complete", cred.toJSON());
    log("registered: " + JSON.stringify(rr));
    log("signing in with the passkey: hold B4 again");
    const ao = await post("/login/begin");
    const as = await navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(ao.publicKey)});
    const ar = await post("/login/complete", as.toJSON());
    log("signed in: " + JSON.stringify(ar));
  } catch (e) {
    log("error: " + e);
    await post("/fail", {error: String(e)});
  }
}
run();
</script>"""


class Site:
    def __init__(self):
        self.server = Fido2Server(PublicKeyCredentialRpEntity(id="localhost", name="InkVault passkey test"),
                                  attestation="none", verify_origin=lambda o: o.startswith("http://localhost:"))
        self.creds = []
        self.state = None
        self.result = {}
        self.done = threading.Event()

    def handle(self, path, body):
        if path == "/register/begin":
            opts, self.state = self.server.register_begin(
                PublicKeyCredentialUserEntity(id=b"inkvault-test-user", name="vix@example.com", display_name="Vix"),
                credentials=self.creds, resident_key_requirement="required", user_verification="preferred")
            return dict(opts)
        if path == "/register/complete":
            ad = self.server.register_complete(self.state, body)
            self.creds.append(ad.credential_data)
            self.result["register"] = {"flags": int(ad.flags), "aaguid": str(ad.credential_data.aaguid),
                                       "cred_len": len(ad.credential_data.credential_id)}
            return self.result["register"]
        if path == "/login/begin":
            opts, self.state = self.server.authenticate_begin(user_verification="preferred")   # no list: discoverable
            return dict(opts)
        if path == "/login/complete":
            c = self.server.authenticate_complete(self.state, self.creds, body)
            handle = body.get("response", {}).get("userHandle")
            self.result["login"] = {"same_credential": c.credential_id == self.creds[0].credential_id,
                                    "user_handle": handle}
            self.done.set()
            return self.result["login"]
        if path == "/fail":
            self.result["error"] = body.get("error")
            self.done.set()
            return {}
        raise KeyError(path)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8793)
    ap.add_argument("--timeout", type=float, default=120.0)
    a = ap.parse_args()
    site = Site()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, data, ctype="application/json"):
            raw = data.encode() if isinstance(data, str) else json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/":
                self.reply(200, PAGE, "text/html; charset=utf-8")
            else:
                self.reply(404, {})

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
                self.reply(200, site.handle(self.path, body))
            except Exception as e:                 # a failed check is the test's result, not a crash
                site.result.setdefault("error", "%s: %s" % (self.path, e))
                site.done.set()
                self.reply(400, {"error": str(e)})

    httpd = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    print("serving http://localhost:%d/" % a.port, flush=True)
    if not site.done.wait(a.timeout):
        site.result.setdefault("error", "timeout")
    httpd.shutdown()
    print("@@RESULT " + json.dumps(site.result), flush=True)
    return 0 if "login" in site.result and "error" not in site.result else 1


if __name__ == "__main__":
    sys.exit(main())
