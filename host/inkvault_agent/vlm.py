"""Visual "what does this page look like" signal with a small local vision model.

SmolVLM-500M-Instruct (Apache-2.0) runs in its own llama-server with the multimodal projector:

    host/tools/llm_server.sh start-vlm          # 127.0.0.1:8082

The agent shows it a downscaled screenshot of the screen and asks only for the brand the page
shows. The answer is untrusted like any model output: it can only make the device MORE careful
(raise the phishing risk / name the look-alike), never less, and it never chooses a field type.
The screenshot is a 0600 temp file, deleted right after it was encoded.
"""
import base64
import io
import json
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request

VLM_URL_DEFAULT = "http://127.0.0.1:8082"
MAX_WIDTH = 640                    # small image = fast prompt on the uConsole CPU
PROMPT = ("This is a screenshot of a computer screen. Which company, bank or service does the "
          "login page on it show (its logo or name)? Answer JSON: {\"brand\": name or null}.")


class Vlm:
    def __init__(self, url=VLM_URL_DEFAULT, timeout=60.0):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("the vision model must run on this machine (127.0.0.1)")
        self.url = url.rstrip("/")
        self.timeout = timeout

    def available(self):
        try:
            with urllib.request.urlopen(self.url + "/health", timeout=0.5) as r:
                return r.status == 200
        except Exception:
            return False

    @staticmethod
    def encode(png_bytes, max_width=MAX_WIDTH):
        """PNG bytes -> base64 JPEG data URI, downscaled to max_width (Pillow)."""
        from PIL import Image
        im = Image.open(io.BytesIO(png_bytes)).convert("RGB")
        if im.width > max_width:
            im = im.resize((max_width, max(1, im.height * max_width // im.width)))
        buf = io.BytesIO()
        im.save(buf, "JPEG", quality=80)
        return "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode("ascii")

    @staticmethod
    def screen_png():
        """Screenshot of the screen as PNG bytes (temp file 0600, deleted at once)."""
        from .perceive import ocr
        d = os.environ.get("XDG_RUNTIME_DIR")
        d = d if d and os.path.isdir(d) else None
        fd, path = tempfile.mkstemp(prefix="iv-vlm-", suffix=".png", dir=d)
        os.close(fd)
        os.chmod(path, 0o600)
        try:
            ocr.screenshot(path)
            with open(path, "rb") as f:
                return f.read()
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def brand(self, png_bytes=None):
        """-> brand name the screen shows (≤ 40 chars) or None (unknown / VLM unusable)."""
        try:
            data_uri = self.encode(png_bytes if png_bytes is not None else self.screen_png())
        except Exception:                      # noqa: BLE001 - no screenshot / no Pillow: no signal
            return None
        body = {
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": data_uri}},
                {"type": "text", "text": PROMPT}]}],
            "temperature": 0, "max_tokens": 24,
            "response_format": {"type": "json_schema", "json_schema": {"name": "brand", "schema": {
                "type": "object", "additionalProperties": False, "required": ["brand"],
                "properties": {"brand": {"type": ["string", "null"], "maxLength": 40}}}}},
        }
        req = urllib.request.Request(self.url + "/v1/chat/completions", json.dumps(body).encode(),
                                     {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                ans = json.loads(json.load(r)["choices"][0]["message"]["content"])
        except (urllib.error.URLError, OSError, KeyError, ValueError, IndexError, TypeError):
            return None
        b = ans.get("brand") if isinstance(ans, dict) else None
        if not isinstance(b, str):
            return None
        b = " ".join(b.split())[:40]
        return None if not b or b.lower() in ("null", "none", "unknown", "n/a") else b
