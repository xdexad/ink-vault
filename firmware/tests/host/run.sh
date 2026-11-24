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
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/link" \
  "$HERE/test_link.c" "$APP/link/cobs.c" -o "$OUT/test_link"
"$OUT/test_link"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/otp" \
  "$HERE/test_base32.c" "$APP/otp/base32.c" -o "$OUT/test_base32"
"$OUT/test_base32"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/gen" \
  "$HERE/test_pwgen.c" "$APP/gen/pwgen.c" "$APP/gen/wordlist.c" "$APP/gen/wordlist_eff.c" \
  -lm -o "$OUT/test_pwgen"
"$OUT/test_pwgen" "$HERE/../../tools/data/eff_large_wordlist.txt"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP" -I"$APP/gen" \
  "$HERE/test_settings.c" "$APP/settings.c" "$APP/gen/pwgen.c" "$APP/gen/wordlist.c" "$APP/gen/wordlist_eff.c" \
  -lm -o "$OUT/test_settings"
"$OUT/test_settings"
