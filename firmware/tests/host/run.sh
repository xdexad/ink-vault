#!/usr/bin/env bash
# Build and run the host unit tests (native gcc). Usage: firmware/tests/host/run.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$HERE/../../inkvault_cmake/app"
OUT="${TMPDIR:-/tmp}/inkvault_host_tests"
mkdir -p "$OUT"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub" -I"$APP/usb" \
  "$HERE/test_usb.c" "$APP/usb/usb_keymap.c" "$APP/usb/usb_desc.c" -o "$OUT/test_usb"
"$OUT/test_usb"
