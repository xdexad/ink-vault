"""OCR fallback: windows that do not expose accessibility - e.g. Alacritty or foot - waiting at
a password prompt.

    screenshot (grim on wlroots / labwc, gnome-screenshot on GNOME) -> tesseract (English) ->
    text lines -> the one visible prompt (prompts.py) -> a FieldSet with one field.

Privacy: the screenshot goes to a private temporary file (0600, $XDG_RUNTIME_DIR) and is deleted
right after OCR; only the prompt line is kept, never the rest of the screen text.

Limits (said in every plan from this source): the agent cannot see which window has the keyboard,
so it (1) only plans when exactly one prompt is visible, at the bottom of its text block (the place
a terminal waits), (2) takes a second screenshot right before typing and stops if the prompt is gone,
(3) never presses Enter - the user does.
"""
import csv
import io
import os
import shutil
import subprocess
import tempfile
import time

from .. import prompts
from ..model import Field, FieldSet
from .atspi import PerceptionError

OCR_TIMEOUT_S = 20


def available():
    return bool(shutil.which("tesseract")) and _screenshot_tool() is not None


def _screenshot_tool():
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("grim"):
        return "grim"
    if shutil.which("gnome-screenshot"):
        return "gnome-screenshot"
    if shutil.which("grim"):
        return "grim"
    return None


def screenshot(path):
    tool = _screenshot_tool()
    if tool is None:
        raise PerceptionError("no screenshot tool (grim or gnome-screenshot)")
    cmd = ["grim", path] if tool == "grim" else ["gnome-screenshot", "-f", path]
    r = subprocess.run(cmd, capture_output=True, timeout=OCR_TIMEOUT_S)
    if r.returncode != 0 or not os.path.exists(path) or os.path.getsize(path) == 0:
        if tool == "grim" and shutil.which("gnome-screenshot"):
            r = subprocess.run(["gnome-screenshot", "-f", path], capture_output=True, timeout=OCR_TIMEOUT_S)
        if r.returncode != 0 or not os.path.exists(path):
            raise PerceptionError("screenshot failed (%s)" % tool)


def parse_tsv(tsv):
    """tesseract TSV -> lines [{text, block, bbox [x, y, w, h], conf}] in reading order."""
    lines = {}
    for row in csv.DictReader(io.StringIO(tsv), delimiter="\t", quoting=csv.QUOTE_NONE):
        try:
            if int(row.get("level") or 0) != 5:
                continue
            word = (row.get("text") or "").strip()
            conf = float(row.get("conf") or -1)
            if not word or conf < 0:
                continue
            key = (int(row["page_num"]), int(row["block_num"]), int(row["par_num"]), int(row["line_num"]))
            x, y, w, h = (int(row[k]) for k in ("left", "top", "width", "height"))
        except (KeyError, ValueError):
            continue
        ln = lines.setdefault(key, {"words": [], "block": key[1], "box": [x, y, x + w, y + h], "conf": []})
        ln["words"].append(word)
        ln["conf"].append(conf)
        b = ln["box"]
        b[0], b[1], b[2], b[3] = min(b[0], x), min(b[1], y), max(b[2], x + w), max(b[3], y + h)
    out = []
    for key in sorted(lines):
        ln = lines[key]
        b = ln["box"]
        out.append({"text": " ".join(ln["words"]), "block": ln["block"], "key": key,
                    "bbox": [b[0], b[1], b[2] - b[0], b[3] - b[1]],
                    "conf": sum(ln["conf"]) / len(ln["conf"])})
    return out


def ocr_lines():
    """Screenshot + OCR -> lines; the image is deleted before returning."""
    d = os.environ.get("XDG_RUNTIME_DIR")
    d = d if d and os.path.isdir(d) else None
    fd, path = tempfile.mkstemp(prefix="iv-ocr-", suffix=".png", dir=d)
    os.close(fd)
    os.chmod(path, 0o600)
    try:
        t0 = time.monotonic()
        screenshot(path)
        t1 = time.monotonic()
        r = subprocess.run(["tesseract", path, "stdout", "-l", "eng", "--psm", "3", "tsv"],
                           capture_output=True, timeout=OCR_TIMEOUT_S)
        if r.returncode != 0:
            raise PerceptionError("tesseract failed")
        t2 = time.monotonic()
        return parse_tsv(r.stdout.decode("utf-8", "replace")), {
            "screenshot": int((t1 - t0) * 1000), "ocr": int((t2 - t1) * 1000)}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def find_prompt(lines, app_hint=None):
    """-> (Prompt, line) for the single prompt at the bottom of its text block.
    Raises prompts.SystemPrompt if a system password prompt is visible anywhere, and
    PerceptionError if several different prompts are visible."""
    last_of_block = {}
    for ln in lines:
        last_of_block[ln["block"]] = ln
    found = []
    for ln in lines:
        p = prompts.classify_prompt(ln["text"], app_hint)       # may raise SystemPrompt
        if p is not None and last_of_block.get(ln["block"]) is ln and p.app_id:
            found.append((p, ln))
    labels = {p.label for p, _ in found}
    if len(labels) > 1:
        raise PerceptionError("several prompts are visible on the screen: close the others first")
    return found[0] if found else (None, None)


def perceive(app_hint=None):
    t0 = time.monotonic()
    lines, timing = ocr_lines()
    fs = FieldSet(source="ocr", app_kind="terminal", app_name=app_hint or "screen", window={"active": None})
    try:
        p, ln = find_prompt(lines, app_hint)
    except prompts.SystemPrompt:
        fs.refusal = "a system password prompt (sudo / su / polkit) is on the screen: InkVault never types it"
        p = None
    if p is not None:
        fs.domain = p.app_id
        fs.terminal_prompt = True
        fs.fields = [Field(id="f0", role="password" if p.field_type == "password" else "text",
                           name=p.label, label=p.label, heading=p.what,
                           input_type="password" if p.field_type == "password" else "text",
                           bbox=ln["bbox"])]
        fs.warnings.append("OCR: the window with the keyboard cannot be checked; Enter is left to you")
    timing["ocr_total"] = int((time.monotonic() - t0) * 1000)
    timing["ocr_lines"] = len(lines)
    fs.timing_ms = timing
    return fs


def reverify(fs, field_id):
    """Right before typing: a second screenshot must still show the same prompt."""
    f = fs.field_by_id(field_id)
    lines, _ = ocr_lines()
    try:
        p, _ = find_prompt(lines, fs.app_name if fs.app_name != "screen" else None)
    except prompts.SystemPrompt:
        raise PerceptionError("a system password prompt appeared")
    if p is None or p.label != f.label:
        raise PerceptionError("the prompt is no longer on the screen")
    return True
