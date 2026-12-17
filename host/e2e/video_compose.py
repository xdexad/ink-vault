#!/usr/bin/env python3
"""Compose the demo video from a video_run.py recording: the screen, the device's e-paper beside it, step captions.

    python3 host/e2e/video_compose.py [OUT]            # OUT = the video_run.py folder (default as video_run.py)
    python3 host/e2e/video_compose.py OUT --dry        # print the timeline only
    python3 host/e2e/video_compose.py OUT --preview    # 640x360, fast (check the timing before the full render)

Reads OUT/events.jsonl, OUT/fb/*.png (the e-paper frame buffer at each key moment) and the screencast
(OUT/screen.mp4 or OUT/screen.webm with its screen.json = {start, stop}). Writes OUT/inkvault_demo.mp4 (1920x1080,
H.264, 25 fps, no audio) and OUT/captions.srt (the same captions as subtitles, for a narrated cut).

Layout: a title bar with the step, the screen on the left, the e-paper picture (always the latest dump at that
moment) on the right, and a caption line under both. Each background frame is drawn once with Pillow per
timeline segment; ffmpeg lays the screen over it (concat list with durations + overlay), so the render needs only
Pillow and ffmpeg with libx264. Everything shown is synthetic: demo sites, the demo vault, the published test card.
"""
import argparse
import json
import os
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.environ.get("IV_VIDEO_OUT") or os.path.join(ROOT, "host", "e2e", "build", "video")

W, H = 1920, 1080
BG, PANEL, TEXT, DIM, ACCENT = (24, 26, 31), (36, 39, 46), (236, 233, 226), (150, 152, 160), (190, 30, 35)
TOP, BOTTOM = 96, 132                         # title bar and caption bar heights
SCREEN_BOX = (40, TOP + 16, 1400, H - BOTTOM - 16)       # x0, y0, x1, y1: the screen is fitted inside
DEVICE_BOX = (1440, TOP + 16, W - 40, H - BOTTOM - 16)
INTRO_S, OUTRO_S = 3.0, 4.0

STEP_TITLES = {
    "setup": "InkVault: passwords typed by a device you hold",
    "login": "Sign in: one hotkey, one hold on the device",
    "2fa": "Password and 2FA code in one go",
    "phish": "A look-alike site",
    "card": "Card checkout",
    "flow": "A multi-step sign-in",
    "app": "The desktop app",
}
CAPTIONS = {
    "idle": "The sign-in page is open. The owner presses the fill hotkey.",
    "hotkey": "The computer asks the device for this site. The link never carries a password.",
    "request": "The device shows which site asks for which entry. Hold B4 to allow, B1 to refuse.",
    "hold": "Allowed on the device. It types the fields itself, as a USB keyboard.",
    "done": "Done: the password went from the device into the page; the computer never stored it.",
    "blocked": "Blocked: the domain only looks like the bank. Nothing is typed.",
    "owner_click": "The page asks something only the owner should answer: the owner clicks.",
}
STEP_CAPTIONS = {
    ("2fa", "done"): "Password and the current 2FA code, typed after a single hold.",
    ("card", "request"): "A card payment: the device shows the shop and which card. Hold B4.",
    ("card", "done"): "Number, name and expiry typed. The CVV is left to the owner, Pay is never pressed.",
    ("flow", "done"): "Every page of the sign-in gets its field, typed by the device again.",
    ("phish", "idle"): "This page copies the bank's look on another domain.",
}
APP_CAPTION = "The desktop app: the device, the vault's titles (no secrets), the fill history and the settings."
INTRO = "Synthetic data only: demo sites, a demo vault and the published test card."
OUTRO = "InkVault: open source, STM32C5 + e-paper. The secrets stay on the device."


def font(size, bold=False):
    for f in (("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"),):
        for d in ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/share/fonts/TTF"):
            p = os.path.join(d, f)
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def load_events(out):
    evs = []
    with open(os.path.join(out, "events.jsonl"), encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                evs.append(json.loads(ln))
    return evs


def caption_for(ev):
    step, event = ev.get("step"), ev.get("event", "")
    if step == "app":
        return APP_CAPTION
    if event == "result":
        return None                               # keeps the caption before it
    return STEP_CAPTIONS.get((step, event)) or CAPTIONS.get(event)


def timeline(evs, t0, t1):
    """-> [(start_s, end_s, title, caption, png)] covering 0 .. t1 - t0 without gaps."""
    segs, title, cap, png = [], STEP_TITLES["setup"], INTRO, None
    marks = [(0.0, title, cap, png)]
    for ev in evs:
        if ev.get("event") == "end":
            break
        t = (ev.get("t_cmd") or ev.get("t")) - t0
        title = STEP_TITLES.get(ev.get("step"), title)
        cap = caption_for(ev) or cap
        if ev.get("png"):
            png = ev["png"]
        if ev.get("step") == "setup":
            continue
        marks.append((max(INTRO_S, t), title, cap, png))
    end = t1 - t0
    marks.append((max(marks[-1][0] + 0.5, end - OUTRO_S), STEP_TITLES["setup"], OUTRO, png))
    for (a, ti, c, p), nxt in zip(marks, marks[1:] + [(end, None, None, None)]):
        if nxt[0] - a < 0.05:
            continue
        if segs and segs[-1][2:] == (ti, c, p):          # nothing changes on screen: one longer segment
            segs[-1] = (segs[-1][0], nxt[0], ti, c, p)
        else:
            segs.append((a, nxt[0], ti, c, p))
    return segs


def wrap(draw, text, fnt, width):
    lines, cur = [], ""
    for w in text.split():
        t = (cur + " " + w).strip()
        if draw.textlength(t, font=fnt) <= width or not cur:
            cur = t
        else:
            lines.append(cur)
            cur = w
    return lines + ([cur] if cur else [])


def background(title, caption, png, out, step_no):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, W, TOP), fill=PANEL)
    d.rectangle((0, TOP - 4, W, TOP), fill=ACCENT)
    d.text((40, 24), "InkVault", font=font(38, True), fill=TEXT)
    d.text((260, 31), title, font=font(30), fill=TEXT)
    if step_no:
        d.text((W - 40, 31), step_no, font=font(26), fill=DIM, anchor="ra")
    x0, y0, x1, y1 = SCREEN_BOX
    d.rectangle((x0 - 2, y0 - 2, x1 + 2, y1 + 2), outline=PANEL, width=2)
    x0, y0, x1, y1 = DEVICE_BOX
    d.rounded_rectangle((x0, y0, x1, y1), radius=18, fill=PANEL)
    d.text(((x0 + x1) // 2, y1 - 40), "the device's screen", font=font(22), fill=DIM, anchor="ma")
    if png and os.path.exists(os.path.join(out, png)):
        fb = Image.open(os.path.join(out, png)).convert("RGB")
        k = min((x1 - x0 - 40) / fb.width, (y1 - y0 - 90) / fb.height)
        fb = fb.resize((int(fb.width * k), int(fb.height * k)), Image.LANCZOS)
        img.paste(fb, ((x0 + x1 - fb.width) // 2, y0 + 24))
    d.rectangle((0, H - BOTTOM, W, H), fill=PANEL)
    fnt = font(34)
    lines = wrap(d, caption or "", fnt, W - 120)[:2]
    y = H - BOTTOM + (BOTTOM - 46 * len(lines)) // 2
    for ln in lines:
        d.text((W // 2, y), ln, font=fnt, fill=TEXT, anchor="ma")
        y += 46
    return img


def srt_time(s):
    ms = int(round(s * 1000))
    return "%02d:%02d:%02d,%03d" % (ms // 3600000, ms // 60000 % 60, ms // 1000 % 60, ms % 1000)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out", nargs="?", default=OUT)
    ap.add_argument("--dry", action="store_true", help="print the timeline only")
    ap.add_argument("--preview", action="store_true", help="small and fast render (640x360)")
    a = ap.parse_args()
    out = os.path.abspath(a.out)
    screen = next((os.path.join(out, f) for f in ("screen.mp4", "screen.webm") if os.path.exists(os.path.join(out, f))),
                  None)
    if not screen:
        sys.exit("no screen.mp4 / screen.webm in %s (record with IV_SCREENCAST)" % out)
    with open(os.path.splitext(screen)[0] + ".json", encoding="utf-8") as f:
        cast = json.load(f)
    evs = load_events(out)
    segs = timeline(evs, cast["start"], cast["stop"])
    steps = [s for s in STEP_TITLES if s != "setup"]
    if a.dry:
        for s, e, ti, c, p in segs:
            print("%7.2f %7.2f  %-44s %-40s %s" % (s, e, ti[:44], (c or "")[:40], p or ""))
        return 0
    work = os.path.join(out, "compose")
    os.makedirs(work, exist_ok=True)
    lst, srt, last = [], [], None
    for i, (s, e, ti, c, p) in enumerate(segs):
        step = next((k for k, v in STEP_TITLES.items() if v == ti), "setup")
        no = "%d / %d" % (steps.index(step) + 1, len(steps)) if step in steps else ""
        f = os.path.join(work, "bg_%03d.png" % i)
        background(ti, c, p, out, no).save(f)
        lst.append("file '%s'\nduration %.3f\n" % (f, e - s))
        last = f
        if c and (not srt or srt[-1][2] != c):
            srt.append([s, e, c])
        elif srt:
            srt[-1][1] = e
    with open(os.path.join(work, "bg.txt"), "w", encoding="utf-8") as fh:
        fh.write("".join(lst) + "file '%s'\n" % last)
    with open(os.path.join(out, "captions.srt"), "w", encoding="utf-8") as fh:
        for n, (s, e, c) in enumerate(srt, 1):
            fh.write("%d\n%s --> %s\n%s\n\n" % (n, srt_time(s), srt_time(e), c))
    x0, y0, x1, y1 = SCREEN_BOX
    # the background has one frame per segment: make it a 25 fps stream first, or the overlay (driven by its main
    # input) would sample the screen only at segment starts and freeze it in between
    fc = ("[0:v]fps=25[bg];[1:v]fps=25,scale=%d:%d:force_original_aspect_ratio=decrease[s];"
          "[bg][s]overlay=x=%d+(%d-overlay_w)/2:y=%d+(%d-overlay_h)/2:shortest=1,format=yuv420p"
          % (x1 - x0, y1 - y0, x0, x1 - x0, y0, y1 - y0))
    if a.preview:
        fc += ",scale=640:360"
    target = os.path.join(out, "inkvault_demo_preview.mp4" if a.preview else "inkvault_demo.mp4")
    cmd = ["ffmpeg", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", os.path.join(work, "bg.txt"),
           "-i", screen, "-filter_complex", fc, "-an", "-c:v", "libx264",
           "-preset", "ultrafast" if a.preview else "medium", "-crf", "28" if a.preview else "20",
           "-movflags", "+faststart", target]
    subprocess.run(cmd, check=True)
    print("video: %s (%.1f s, %d segments), subtitles: captions.srt" % (target, segs[-1][1], len(segs)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
