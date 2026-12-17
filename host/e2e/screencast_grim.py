#!/usr/bin/env python3
"""Screencast for wlroots desktops (labwc, sway, wayfire) without a recorder: `grim` screenshots at a steady rate.

The video_run.py screencast interface (IV_SCREENCAST=host/e2e/screencast_grim.py):

    screencast_grim.py <out.webm|out.mp4> [--area X,Y,W,H] [--fps 6]

Runs until SIGINT / SIGTERM, then encodes the frames with their real capture times (an ffmpeg concat list with
per-frame durations, so a slow frame does not shift the rest) and writes <out>.json = {"start", "stop"} in epoch
seconds next to the video, which video_compose.py uses to line the screen up with the device's events.
Frames are PNG files (fast compression; some grim builds lack JPEG) in a temporary folder next to the output,
deleted after encoding.
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time

stop = False


def _stop(*_):
    global stop
    stop = True


def encode(frames, out, fps):
    """frames: [(epoch, path)] -> out (H.264 for .mp4, VP8 for .webm), constant fps for players."""
    lst = os.path.join(os.path.dirname(frames[0][1]), "frames.txt")
    with open(lst, "w", encoding="utf-8") as f:
        for (t, p), nxt in zip(frames, frames[1:] + [(frames[-1][0] + 1.0 / fps, None)]):
            f.write("file '%s'\nduration %.3f\n" % (p, max(0.001, nxt[0] - t)))
        f.write("file '%s'\n" % frames[-1][1])          # concat demuxer: the last duration needs a repeated entry
    codec = (["-c:v", "libvpx", "-b:v", "3M", "-deadline", "realtime", "-cpu-used", "8"] if out.endswith(".webm")
             else ["-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-pix_fmt", "yuv420p"])
    subprocess.run(["ffmpeg", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", lst,
                    "-vf", "fps=%d,scale=trunc(iw/2)*2:trunc(ih/2)*2" % fps] + codec + [out], check=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out")
    ap.add_argument("--area", help="X,Y,W,H (default: the whole output)")
    ap.add_argument("--fps", type=int, default=6)
    a = ap.parse_args()
    if not shutil.which("grim") or not shutil.which("ffmpeg"):
        sys.exit("screencast_grim: needs grim and ffmpeg")
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    out = os.path.abspath(a.out)
    tmp = tempfile.mkdtemp(prefix="cast-", dir=os.path.dirname(out))
    geo = []
    if a.area:
        x, y, w, h = a.area.split(",")
        geo = ["-g", "%s,%s %sx%s" % (x, y, w, h)]
    frames, start, period = [], time.time(), 1.0 / a.fps
    try:
        while not stop:
            t = time.time()
            p = os.path.join(tmp, "%06d.png" % len(frames))
            if subprocess.run(["grim", "-t", "png", "-l", "1"] + geo + [p],      # PNG: not every grim has JPEG
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                frames.append((t, p))
            time.sleep(max(0.0, period - (time.time() - t)))
        end = time.time()
        if not frames:
            sys.exit("screencast_grim: no frame captured (not a wlroots session? WAYLAND_DISPLAY set?)")
        with open(os.path.splitext(out)[0] + ".json", "w", encoding="utf-8") as f:     # before the slow part
            json.dump({"start": round(frames[0][0], 3), "stop": round(end, 3), "frames": len(frames),
                       "tool": "grim"}, f)
        signal.signal(signal.SIGINT, signal.SIG_IGN)       # a second Ctrl+C must not kill the encoder halfway
        encode(frames, out, a.fps)
        print("screencast: %d frames, %.1f s -> %s" % (len(frames), end - start, out))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
