#!/usr/bin/env bash
# Work on the development host (uConsole / Raspberry Pi with the ST-LINK and the board's USB) from the
# computer where the code is edited. Everything is built, flashed and tested there.
#
#   firmware/tools/remote.sh sync                 copy the working tree to the host (by checksum, no times)
#   firmware/tools/remote.sh build [VAR=… ...]    sync + firmware/tools/build_flash.sh (e.g. DEMO=1 CCID=ON)
#   firmware/tools/remote.sh flash [VAR=… ...]    sync + build + flash over SWD + verify + reset
#   firmware/tools/remote.sh reset                hardware reset over SWD (also wakes from Standby)
#   firmware/tools/remote.sh uart <args...>       firmware/tools/uart.py there (ST-LINK console found by id)
#   firmware/tools/remote.sh matrix               sync + every build option combination there (build_matrix.sh)
#   firmware/tools/remote.sh test [--fuzz]        sync + host/e2e/regress.sh there
#   firmware/tools/remote.sh sh <command...>      any command in the working copy there
#
# Environment: IV_HOST (default xdexad@clockworkpi.local), IV_DIR (default inkvault, relative to the home
# directory there), IV_SSH_OPTS (extra ssh options, e.g. "-o HostKeyAlias=clockworkpi.local" with IV_HOST set
# to the direct-cable address when the .local name resolves to a Wi-Fi address that comes and goes). Tools there: arm-none-eabi-gcc, ninja, CMake >= 3.30 (a venv in ~/.venvs/inkvault is put
# first in PATH), ST's OpenOCD (see openocd/nucleo-c5a3.cfg) or STM32_Programmer_CLI.
# Files are copied without their times (the host's clock may differ); local-only files (.git/info/exclude)
# and the vendor documents stay here.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
IV_HOST="${IV_HOST:-xdexad@clockworkpi.local}"
IV_DIR="${IV_DIR:-inkvault}"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8)
# shellcheck disable=SC2206
[ -n "${IV_SSH_OPTS:-}" ] && SSH+=($IV_SSH_OPTS)

remote() {
  "${SSH[@]}" "$IV_HOST" "export PATH=\$HOME/.venvs/inkvault/bin:\$PATH; cd \"$IV_DIR\" && $*"
}

sync_tree() {
  "${SSH[@]}" "$IV_HOST" "mkdir -p \"$IV_DIR\""
  # local-only files listed in .git/info/exclude (private notes) stay on this computer
  local own=()
  [ -f "$ROOT/.git/info/exclude" ] && own=(--exclude-from "$ROOT/.git/info/exclude")
  rsync -rlpD --checksum --delete \
    --include '/datasheets/' --include '/datasheets/INDEX.md' --include '/datasheets/FILES.md' --exclude '/datasheets/*' \
    --exclude 'build/' --exclude '__pycache__' --exclude '*.su' --exclude '.board_lock/' \
    --exclude 'host/.venv/' --exclude 'host/models/' --exclude 'host/third_party/' --exclude '*.gguf' \
    --exclude 'host/eval/captures/' --exclude 'host/e2e/build/' --exclude 'release/dist/' \
    "${own[@]}" -e "${SSH[*]}" "$ROOT/" "$IV_HOST:$IV_DIR/"
}

args() { [ $# -eq 0 ] || printf '%q ' "$@"; }

case "${1:-}" in
  sync)  sync_tree; echo "synced to $IV_HOST:$IV_DIR" ;;
  build) shift; sync_tree; remote "env $(args "$@") firmware/tools/build_flash.sh" ;;
  flash) shift; sync_tree; remote "env $(args "$@") firmware/tools/build_flash.sh flash" ;;
  reset) remote "firmware/tools/build_flash.sh reset" ;;
  uart)  shift; remote "python3 -u firmware/tools/uart.py $(args "$@")" ;;
  matrix) sync_tree; remote "firmware/tools/build_matrix.sh" ;;
  test)  shift; sync_tree; remote "host/e2e/regress.sh $(args "$@")" ;;
  sh)    shift; remote "$*" ;;
  *)
    echo "usage: $0 sync | build [VAR=…] | flash [VAR=…] | reset | matrix | uart <args> | test [--fuzz] | sh <command>" >&2
    exit 1
    ;;
esac
