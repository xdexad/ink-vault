#!/usr/bin/env bash
# Develop on the laptop, run only on the uConsole: sync the app there and drive inkvaultd over ssh.
#
#   host/inkvault_app/tools/app.sh sync [--deps]   copy host/inkvault_app (with --deps also the
#                                                    agent and link library via their own sync scripts)
#   host/inkvault_app/tools/app.sh test            sync + unit tests on the uConsole
#   host/inkvault_app/tools/app.sh start [ARGS]    sync + start inkvaultd in the background
#                                                    (ARGS e.g. --mock --fill stub; log /tmp/inkvaultd.log)
#   host/inkvault_app/tools/app.sh stop|status|log
#   host/inkvault_app/tools/app.sh open [VIEW]     open the app window on the uConsole screen
#                                                    (VIEW: device|vault|history|settings); close closes it
#   host/inkvault_app/tools/app.sh shot [FILE]     screenshot of the uConsole screen to FILE
#   host/inkvault_app/tools/app.sh uicheck         click-through UI test in a window on the uConsole
#   host/inkvault_app/tools/app.sh ctl CMD [ARG]   python3 -m inkvault_app ctl CMD (fill, press b4, ...)
#
#   host/inkvault_app/tools/app.sh service start|stop|status   the installed inkvaultd.service
#
# Locks (firmware/tools/board_lock.sh, role "app"): the real device (start without --mock, service start)
# takes "board"; a window on the uConsole screen (open, uicheck) takes "uconsole". BUSY → nothing runs.
# stop / service stop / close / the end of uicheck release what app holds.
#
# Environment: UC_HOST (default xdexad@clockworkpi.local), UC_DIR (default inkvault).
set -euo pipefail

UC_HOST="${UC_HOST:-xdexad@clockworkpi.local}"
UC_DIR="${UC_DIR:-inkvault}"
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8)
DESK_ENV='export XDG_RUNTIME_DIR=/run/user/$(id -u) WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-0}
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus PYTHONPATH=$HOME/'"$UC_DIR"'/host'
LOG=/tmp/inkvaultd.log
LOCK="$ROOT/firmware/tools/board_lock.sh"

lock() {      # lock board|uconsole REASON — exit 1 (nothing runs) if another role holds it
    RES="$1" "$LOCK" acquire app "$2" || { echo "app.sh: $1 is busy, not running" >&2; exit 1; }
}
unlock() {    # release if app holds it
    if RES="$1" "$LOCK" check app 2>/dev/null; then RES="$1" "$LOCK" release app; fi
}

remote() { "${SSH[@]}" "$UC_HOST" "$DESK_ENV; cd \$HOME/$UC_DIR/host && $*"; }

sync() {
    if [ "${1:-}" = "--deps" ]; then
        "$ROOT/host/tools/uconsole.sh" sync      # inkvault_agent (without link/), demo, tools
        "$ROOT/firmware/tools/pi.sh" sync        # link library (host/, no --delete)
    fi
    "${SSH[@]}" "$UC_HOST" "mkdir -p $UC_DIR/host/inkvault_app"
    rsync -a --delete --exclude __pycache__ --exclude '*.pyc' -e "${SSH[*]}" \
        "$ROOT/host/inkvault_app/" "$UC_HOST:$UC_DIR/host/inkvault_app/"
    echo "synced host/inkvault_app to $UC_HOST:~/$UC_DIR"
}

running='python3 -m inkvault_app ctl status >/dev/null 2>&1'

case "${1:-}" in
sync) shift; sync "$@" ;;
test)
    sync
    remote "python3 -m unittest discover -s inkvault_app/tests -t . -v 2>&1 | tail -n 40"
    ;;
start)
    shift
    args=""; [ $# -gt 0 ] && args="$(printf '%q ' "$@")"
    case " $* " in *" --mock "*) ;; *) lock board "inkvaultd on the real device (app.sh start)" ;; esac
    sync
    remote "if $running; then echo 'inkvaultd already running'; exit 0; fi
        setsid nohup python3 -m inkvault_app daemon -v $args </dev/null >$LOG 2>&1 &
        sleep 1.5; tail -n 5 $LOG"
    ;;
stop) remote "python3 -m inkvault_app ctl quit || true"; unlock board ;;
service)
    case "${2:-status}" in
    start) lock board "inkvaultd.service on the real device"; remote "systemctl --user start inkvaultd && systemctl --user is-active inkvaultd" ;;
    stop) remote "systemctl --user stop inkvaultd; systemctl --user is-active inkvaultd || true"; unlock board ;;
    status) remote "systemctl --user is-enabled inkvaultd; systemctl --user is-active inkvaultd || true" ;;
    *) echo "service start|stop|status" >&2; exit 2 ;;
    esac
    ;;
status) remote "python3 -m inkvault_app ctl status" ;;
log) remote "tail -n ${2:-40} $LOG" ;;
open) lock uconsole "app window on the uConsole screen (app.sh open; app.sh close releases)"
    remote "python3 -m inkvault_app ctl open ${2:-}" ;;
uicheck)
    # end-to-end UI check in a Chromium window on the uConsole screen (mock board, no device port)
    lock uconsole "app ui_check: Chromium window on the uConsole screen (mock board)"
    trap 'unlock uconsole' EXIT
    sync
    remote "python3 -u inkvault_app/tests/ui_check.py --shots /tmp/inkvault-ui-shots 2>&1 | grep -v '^\\[\\|^ERR' | tail -n 20"
    ;;
shot)
    # screenshot of the uConsole screen -> local file (default ./inkvault-ui.png)
    remote "grim /tmp/inkvault-ui.png"
    scp -q -o BatchMode=yes "$UC_HOST:/tmp/inkvault-ui.png" "${2:-inkvault-ui.png}"
    remote "rm -f /tmp/inkvault-ui.png"
    echo "screenshot: ${2:-inkvault-ui.png}"
    ;;
close) remote "pkill -f -- '--user-data-dir='\$XDG_RUNTIME_DIR'/inkvault/chromium' && echo closed || echo 'not open'"
    unlock uconsole ;;
ctl) shift; remote "python3 -m inkvault_app ctl $(printf '%q ' "$@")" ;;
*) sed -n '2,22p' "$0"; exit 2 ;;
esac
