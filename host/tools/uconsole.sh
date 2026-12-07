#!/usr/bin/env bash
# Run the host agent and the demo sites on the uConsole; code is edited on the laptop.
#
#   host/tools/uconsole.sh sync             copy host/inkvault_agent (without link/), host/eval,
#                                           host/tools and demo/ to the uConsole
#   host/tools/uconsole.sh test             sync + run the unit tests there
#   host/tools/uconsole.sh run ARGS...      sync + python3 -m inkvault_agent ARGS (desktop session env)
#   host/tools/uconsole.sh demo start|stop|status|log
#                                           demo web server on the uConsole (127.0.0.1:8800)
#   host/tools/uconsole.sh shell CMD...     run a command in ~/inkvault with the desktop env
#   host/tools/uconsole.sh firefox [URL]    open URL in a dedicated test Firefox (own profile,
#                                           accessibility on) on the uConsole screen
#   host/tools/uconsole.sh firefox-close    close that test Firefox (the user's own stays) and wait
#                                           until its profile is free
#   host/tools/uconsole.sh demo-ready       one-command demo recovery (takes RES=uconsole first):
#                                           demo server, llama-server, inkvaultd, fresh test Firefox
#                                           with the 5 demo tabs (DevHub, Northwind, look-alike, checkout,
#                                           card payment), warm-up; prints READY or the failed step
#
# The AI runtime (llama.cpp build, GGUF models) lives OUTSIDE the synced tree, in
# ~/inkvault-ai on the uConsole, so no rsync --delete can remove it.
#
# Environment: UC_HOST (default xdexad@clockworkpi.local), UC_DIR (default inkvault),
# DEMO_PORT (default 8800).
set -euo pipefail

UC_HOST="${UC_HOST:-xdexad@clockworkpi.local}"
UC_DIR="${UC_DIR:-inkvault}"
DEMO_PORT="${DEMO_PORT:-8800}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8)
# Desktop session of the uConsole user (labwc on Wayland, session D-Bus with the a11y bus).
DESK_ENV='export XDG_RUNTIME_DIR=/run/user/$(id -u) WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-0}
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus PYTHONPATH=$HOME/'"$UC_DIR"'/host'

DEMO_PID=/tmp/inkvault-demo.pid
DEMO_STOP="[ -f $DEMO_PID ] && kill \$(cat $DEMO_PID) 2>/dev/null; rm -f $DEMO_PID"

# Close the dedicated test Firefox and wait (≤ 15 s) until no process holds its profile, so a fast
# relaunch does not hit Firefox's "already running / close Firefox" profile-lock dialog.
FF_CLOSE='P=$HOME/inkvault-ai/ff-profile
if pgrep -f -- "--profile $P" >/dev/null; then
    pkill -TERM -f -- "--profile $P"
    for i in $(seq 1 30); do pgrep -f -- "--profile $P" >/dev/null || break; sleep 0.5; done
    pgrep -f -- "--profile $P" >/dev/null && { pkill -KILL -f -- "--profile $P"; sleep 1; }
    echo closed
else
    echo "not running"
fi'

remote() { "${SSH[@]}" "$UC_HOST" "$DESK_ENV; cd \$HOME/$UC_DIR && $*"; }

demo_ready() {
    local owner="${IV_LOCK_OWNER:-demo}" step
    fail() { echo "FAILED at: $1"; exit 1; }
    if ! RES=uconsole "$ROOT/firmware/tools/board_lock.sh" check "$owner" >/dev/null 2>&1; then
        RES=uconsole "$ROOT/firmware/tools/board_lock.sh" acquire "$owner" "demo-ready (demo setup)" \
            || fail "lock: the uConsole is held by someone else (board_lock.sh status)"
    fi
    echo "1/7 lock: RES=uconsole held by $owner"
    sync >/dev/null || fail "sync"
    step=$(remote "if curl -sf -o /dev/null http://localhost:$DEMO_PORT/; then echo 'already running';
        else $DEMO_STOP; setsid nohup python3 demo/server.py --port $DEMO_PORT </dev/null >/tmp/inkvault-demo.log 2>&1 &
             echo \$! >$DEMO_PID; sleep 1; curl -sf -o /dev/null http://localhost:$DEMO_PORT/ && echo started || echo FAIL; fi") \
        || fail "2 demo server"
    echo "2/7 demo server :$DEMO_PORT: $step"; [ "$step" != FAIL ] || fail "2 demo server"
    step=$(remote "if curl -sf http://127.0.0.1:8081/health >/dev/null; then echo 'already running';
        else host/tools/llm_server.sh start ${DEMO_MODEL:-0.6b} >/dev/null 2>&1 && echo 'started ${DEMO_MODEL:-0.6b}' || echo FAIL; fi")
    echo "3/7 llama-server :8081: $step"; [ "$step" != FAIL ] || fail "3 llama-server (host/tools/llm_server.sh log)"
    step=$(remote "systemctl --user is-active --quiet inkvaultd && echo 'already running' ||
        { systemctl --user start inkvaultd && echo started || echo FAIL; }")
    echo "4/7 inkvaultd: $step"; [ "$step" != FAIL ] || fail "4 inkvaultd (systemctl --user status inkvaultd)"
    step=$(remote "$FF_CLOSE") || fail "5 close old test Firefox"
    echo "5/7 old test Firefox: $step"
    local tabs=(devhub.localhost:$DEMO_PORT/ northwind-bank.localhost:$DEMO_PORT/
                northwind-bank-login.localhost:$DEMO_PORT/ eshop.localhost:$DEMO_PORT/checkout
                eshop.localhost:$DEMO_PORT/checkout/payment)     # payment card (demo order: ... checkout, card)
    local warm="" first=1 t
    for t in "${tabs[@]}"; do
        if [ $first = 1 ]; then
            remote "P=\$HOME/inkvault-ai/ff-profile; mkdir -p \$P; GNOME_ACCESSIBILITY=1 setsid nohup firefox --new-instance \
                --profile \$P http://$t </dev/null >/tmp/inkvault-ff.log 2>&1 & sleep 6" || fail "6 start test Firefox"
            first=0
        else
            remote "firefox --profile \$HOME/inkvault-ai/ff-profile http://$t >/dev/null 2>&1; sleep 3" || fail "6 open tab $t"
        fi
        r=$(remote "cd host && python3 -m inkvault_agent fill --dry-run --no-llm --app firefox 2>/dev/null | head -1")
        local name="${t%%.*}"; case "$t" in *payment) name=card ;; esac
        case "$r" in "Plan ready"*) warm="$warm ok:$name" ;; *) warm="$warm FAIL:$name" ;; esac
    done
    echo "6/7 test Firefox (accessibility on) with ${#tabs[@]} tabs, dry runs:$warm"
    case "$warm" in *FAIL*) fail "6 dry run (host/tools/uconsole.sh run fields --app firefox)" ;; esac
    step=$(remote "cd host && python3 -c 'from inkvault_agent.llm import Llm
from inkvault_agent.tests.test_planner import NORTHWIND
l = Llm(timeout=90); print(\"warm\" if l.available() and l.classify(NORTHWIND, ask=[\"f0\"]) else \"no llm (rules only)\")'")
    echo "7/7 model warm-up: $step"
    echo "READY — the visible tab is the last one (card payment); click the first tab (DevHub) to start."
    echo "      lock RES=uconsole stays with $owner: firmware/tools/board_lock.sh release $owner (RES=uconsole) after the demo"
}

sync() {
    "${SSH[@]}" "$UC_HOST" "mkdir -p $UC_DIR/host/inkvault_agent $UC_DIR/host/eval $UC_DIR/host/tools $UC_DIR/demo"
    local R=(rsync -a --delete --exclude __pycache__ --exclude '*.pyc' --exclude .venv/ --exclude models/ --exclude third_party/ --exclude captures/ --exclude '*.gguf' -e "${SSH[*]}")
    # link/ is synced by firmware/tools/pi.sh.
    "${R[@]}" --exclude /link/ "$ROOT/host/inkvault_agent/" "$UC_HOST:$UC_DIR/host/inkvault_agent/"
    [ -d "$ROOT/host/eval" ] && "${R[@]}" --exclude /captures/ "$ROOT/host/eval/" "$UC_HOST:$UC_DIR/host/eval/"
    "${R[@]}" "$ROOT/host/tools/" "$UC_HOST:$UC_DIR/host/tools/"
    "${R[@]}" "$ROOT/demo/" "$UC_HOST:$UC_DIR/demo/"
    echo "synced to $UC_HOST:~/$UC_DIR (host/inkvault_agent, host/eval, host/tools, demo)"
}

case "${1:-}" in
sync) sync ;;
test)
    sync
    remote "python3 -m unittest discover -s demo/tests && cd host && python3 -m unittest discover -s inkvault_agent/tests -t ."
    ;;
run)
    shift
    sync
    remote "cd host && python3 -m inkvault_agent $(printf '%q ' "$@")"
    ;;
shell)
    shift
    remote "$*"
    ;;
firefox)
    url="${2:-http://localhost:$DEMO_PORT/}"
    remote "P=\$HOME/inkvault-ai/ff-profile; mkdir -p \$P
        printf '%s\n' 'user_pref(\"browser.shell.checkDefaultBrowser\", false);' \\
          'user_pref(\"browser.aboutwelcome.enabled\", false);' \\
          'user_pref(\"datareporting.policy.dataSubmissionEnabled\", false);' \\
          'user_pref(\"toolkit.telemetry.enabled\", false);' \\
          'user_pref(\"signon.rememberSignons\", false);' \\
          'user_pref(\"browser.newtabpage.enabled\", false);' \\
          'user_pref(\"browser.startup.homepage_override.mstone\", \"ignore\");' >\$P/user.js
        if pgrep -f -- \"--profile \$P\" >/dev/null; then
            firefox --profile \$P $(printf '%q' "$url") >/dev/null 2>&1
        else
            GNOME_ACCESSIBILITY=1 setsid nohup firefox --new-instance --profile \$P $(printf '%q' "$url") \
                </dev/null >/tmp/inkvault-ff.log 2>&1 &
        fi
        echo 'test firefox: $url'"
    ;;
firefox-close)
    remote "$FF_CLOSE"
    ;;
demo-ready)
    demo_ready
    ;;
demo)
    case "${2:-status}" in
    start)
        sync
        remote "$DEMO_STOP; setsid nohup python3 demo/server.py --port $DEMO_PORT </dev/null >/tmp/inkvault-demo.log 2>&1 &
                echo \$! >$DEMO_PID; sleep 1; curl -s -o /dev/null -w 'demo server: HTTP %{http_code}\\n' http://localhost:$DEMO_PORT/"
        ;;
    stop) remote "$DEMO_STOP; echo stopped" ;;
    status) remote "if [ -f $DEMO_PID ] && kill -0 \$(cat $DEMO_PID) 2>/dev/null; then echo running, pid \$(cat $DEMO_PID); else echo 'not running'; fi" ;;
    log) remote "tail -n 40 /tmp/inkvault-demo.log" ;;
    *) echo "demo start|stop|status|log" >&2; exit 2 ;;
    esac
    ;;
*)
    sed -n '2,18p' "$0"
    exit 2
    ;;
esac
