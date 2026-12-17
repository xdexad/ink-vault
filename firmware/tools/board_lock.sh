#!/usr/bin/env bash
# One lock for the shared test hardware, for several users or terminal sessions (atomic: mkdir).
#
#   firmware/tools/board_lock.sh acquire <name> <reason...>   [RES=board|uconsole]  exit 1 if busy
#   firmware/tools/board_lock.sh release <name>               [RES=...]  (release --force <name>)
#   firmware/tools/board_lock.sh status
#   firmware/tools/board_lock.sh check <name>                 [RES=...]  exit 0 only if <name> holds it
#                                  (no lock directory and no name = single user: always exit 0)
#
# Resources: "board" (ST-LINK flash, UART console, the device's USB link and typing) and
# "uconsole" (hid_capture, browser runs). The lock belongs to the hardware of this computer, so every working tree
# on it shares one: /tmp/inkvault-board-lock-<uid>/<res>/ (IV_LOCK_DIR overrides) with holder and `date` time. If BOARD_LOCK_MIRROR names a local Markdown status table, its "Shared hardware"
# row is updated as a readable mirror (optional).
# Tools that touch the board (build_flash.sh flash*/reset, pi.sh run/hid, uart.py cmd) refuse to run
# unless IV_LOCK_OWNER=<name> holds the "board" lock. Always chain: `board_lock.sh acquire … && …`.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

LOCKS="${IV_LOCK_DIR:-/tmp/inkvault-board-lock-$(id -u)}"
RES="${RES:-board}"
case "$RES" in board|uconsole) ;; *) echo "unknown resource $RES (board|uconsole)" >&2; exit 2 ;; esac
DIR="$LOCKS/$RES"

holder() { [ -f "$DIR/owner" ] && cat "$DIR/owner" || echo "?"; }

MIRROR="${BOARD_LOCK_MIRROR:-}"

mirror() {   # mirror <resource> <name or -> <time> <reason>: update the local status table (best effort)
  [ -f "$MIRROR" ] || return 0
  python3 - "$MIRROR" "$@" <<'EOF' || true
import re, sys
path, res, who, when, reason = sys.argv[1:6]
label = {"board": "board (ST-LINK flash, console, CN13 typing)", "uconsole": "uConsole (capture, ARM runs)"}[res]
s = open(path, encoding="utf-8").read()
row = re.search(r"\| " + re.escape(label) + r" \|[^\n]*", s)
if row:
    if who == "-":
        new = "| %s | — | | free since %s (board_lock.sh) |" % (label, when)
    else:
        new = "| %s | %s | %s | %s |" % (label, who, when, reason.replace("|", "/"))
    s = s[:row.start()] + new + s[row.end():]
    open(path, "w", encoding="utf-8").write(s)
EOF
}

cmd="${1:-status}"
case "$cmd" in
  acquire)
    who="${2:?who}"; shift 2; reason="${*:-}"
    mkdir -p "$LOCKS"
    if mkdir "$DIR" 2>/dev/null; then
      now="$(date '+%Y-%m-%d %H:%M %Z')"
      printf '%s\t%s\t%s\n' "$who" "$now" "$reason" > "$DIR/owner"
      mirror "$RES" "$who" "$now" "$reason"
      echo "$RES locked by $who at $now"
    else
      echo "BUSY: $RES held by $(holder)" >&2
      exit 1
    fi
    ;;
  release)
    force=0
    if [ "${2:-}" = "--force" ]; then force=1; shift; fi
    who="${2:?who}"
    if [ ! -d "$DIR" ]; then echo "$RES is not locked"; exit 0; fi
    owner="$(cut -f1 "$DIR/owner" 2>/dev/null || echo "")"
    if [ "$owner" != "$who" ] && [ $force -eq 0 ]; then
      echo "NOT YOURS: $RES held by $(holder)" >&2
      exit 1
    fi
    rm -rf "$DIR"
    rmdir "$LOCKS" 2>/dev/null || true   # nothing held any more: back to single-user mode
    now="$(date '+%Y-%m-%d %H:%M %Z')"
    mirror "$RES" "-" "$now" ""
    echo "$RES released by $who at $now"
    ;;
  check)
    who="${2-}"
    # A single user (no shared lock directory, no IV_LOCK_OWNER): nothing to coordinate, go ahead.
    if [ -z "$who" ] && [ ! -d "$LOCKS" ]; then exit 0; fi
    owner="$(cut -f1 "$DIR/owner" 2>/dev/null || echo "")"
    if [ -n "$owner" ] && [ "$owner" = "$who" ]; then exit 0; fi
    echo "board_lock: $RES is held by ${owner:-nobody}, not by '${who}'." \
         "Run: firmware/tools/board_lock.sh acquire <name> <reason> && IV_LOCK_OWNER=<name> ..." >&2
    exit 1
    ;;
  status)
    for r in board uconsole; do
      if [ -f "$LOCKS/$r/owner" ]; then echo "$r: $(tr '\t' ' ' < "$LOCKS/$r/owner")"; else echo "$r: free"; fi
    done
    ;;
  *)
    echo "usage: $0 acquire <name> <reason> | release [--force] <name> | check <name> | status   (RES=board|uconsole)" >&2
    exit 2
    ;;
esac
