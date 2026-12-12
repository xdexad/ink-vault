#!/usr/bin/env bash
# Host tests of the smart-card mode (CCID + PIV + DER + USB glue), native gcc with
# ASan/UBSan and OpenSSL (libssl-dev) as the fake platform's crypto.
# Usage: firmware/tests/host/run_ccid.sh   (CERT_OUT=file.der keeps the test certificate)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$HERE/../../inkvault_cmake/app"
OUT="${TMPDIR:-/tmp}/inkvault_host_tests"
mkdir -p "$OUT"
gcc -std=c11 -Wall -Wextra -Werror -Wno-deprecated-declarations -g -O1 -fsanitize=address,undefined \
  -fno-sanitize-recover=undefined -I"$HERE/stub_kc" -I"$APP/ccid" -I"$HERE" -I"$APP/vault" \
  "$HERE/test_ccid.c" "$HERE/ccid_fake_port.c" "$APP/ccid/ccid.c" "$APP/ccid/piv.c" "$APP/ccid/piv_der.c" "$APP/ccid/piv_scan.c" \
  -lcrypto -o "$OUT/test_ccid"
"$OUT/test_ccid"
# USB glue (ccid_usb.c): pending confirmation vs. timeout, B1/B4, vanished host, USB reset
gcc -std=c11 -Wall -Wextra -Werror -Wno-deprecated-declarations -g -O1 -fsanitize=address,undefined \
  -fno-sanitize-recover=undefined -DINKVAULT_CCID=1 -DINKVAULT_DEV_COMMANDS=1 \
  -I"$HERE/stub_ccid_usb" -I"$HERE" -I"$APP/ccid" -I"$APP/usb" -I"$APP/crypto" -I"$APP/vault" -I"$APP" \
  "$HERE/test_ccid_usb.c" "$HERE/ccid_fake_port.c" "$APP/ccid/ccid.c" "$APP/ccid/piv.c" "$APP/ccid/piv_der.c" "$APP/ccid/piv_scan.c" \
  -lcrypto -o "$OUT/test_ccid_usb"
"$OUT/test_ccid_usb"
