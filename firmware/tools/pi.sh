#!/usr/bin/env bash
# Helper for the second test computer (uConsole / Raspberry Pi) that has the board's own USB
# port (CN13) plugged in: USB keyboard capture, USB console, companion link.
# Building and flashing stay on the main computer (ST-LINK there).
#
#   tools/pi.sh sync                  copy firmware/tools and host/ (link library) to the test host
#   tools/pi.sh run <command...>      run a command there (in the synced firmware/tools)
#   tools/pi.sh hid [args]            capture the board's typing there (hid_capture.py)
#   tools/pi.sh usb                   list the board's USB devices there
#
# run / hid need the board lock (board_lock.sh), held by IV_LOCK_OWNER.
# Environment: PI_HOST (default xdexad@clockworkpi.local), PI_DIR (default inkvault,
# relative to the home directory on the test host).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PI_HOST="${PI_HOST:-xdexad@clockworkpi.local}"
PI_DIR="${PI_DIR:-inkvault}"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8)

remote() { "${SSH[@]}" "$PI_HOST" "cd \"$PI_DIR/firmware/tools\" && IV_LOCK_CHECKED=1 $*"; }

need_lock() { "$HERE/board_lock.sh" check "${IV_LOCK_OWNER:-}" || exit 1; }

case "${1:-}" in
  sync)
    "${SSH[@]}" "$PI_HOST" "mkdir -p \"$PI_DIR/firmware/tools\" \"$PI_DIR/host\""
    rsync -a --delete --exclude __pycache__ -e "${SSH[*]}" "$HERE/" "$PI_HOST:$PI_DIR/firmware/tools/"
    # host/ is shared with files that exist only on the test host (venv, models, llama.cpp,
    # eval captures): never --delete there, and never overwrite those directories.
    rsync -a --exclude __pycache__ --exclude .venv --exclude models --exclude third_party \
      --exclude eval/captures --exclude '*.gguf' -e "${SSH[*]}" "$HERE/../../host/" "$PI_HOST:$PI_DIR/host/"
    echo "synced to $PI_HOST:$PI_DIR (firmware/tools, host)"
    ;;
  run)
    need_lock
    shift
    remote "$(printf '%q ' "$@")"
    ;;
  hid)
    need_lock
    shift
    remote "python3 -u hid_capture.py $(printf '%q ' "$@")"
    ;;
  usb)
    "${SSH[@]}" "$PI_HOST" 'lsusb -d 1209:0001; lsusb -d 0483:df11; ls -l /dev/serial/by-id/ 2>/dev/null | grep -i -e 1209 -e inkvault || true'
    ;;
  *)
    echo "usage: $0 sync | run <command...> | hid [args] | usb" >&2
    exit 1
    ;;
esac
