#!/usr/bin/env bash
# Build and run the host unit tests of HOTP/TOTP (app/otp/otp.c) and manual typing
# (app/vault/autotype.c). HMAC comes from OpenSSL (libssl-dev) via stub_otp/otp_host_shim.c.
# Usage: firmware/tests/host/run_otp_autotype.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$HERE/../../inkvault_cmake/app"
OUT="${TMPDIR:-/tmp}/inkvault_host_tests"
mkdir -p "$OUT"
if [ ! -f /usr/include/openssl/hmac.h ]; then
  echo "test_otp, test_autotype: skipped (no OpenSSL headers, install libssl-dev)"
  exit 0
fi
SHIM="$HERE/stub_otp/otp_host_shim.c"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP" -I"$APP/otp" -I"$APP/crypto" \
  "$HERE/test_otp.c" "$APP/otp/otp.c" "$SHIM" -lcrypto -o "$OUT/test_otp"
"$OUT/test_otp"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP" -I"$APP/vault" -I"$APP/otp" -I"$APP/crypto" \
  "$HERE/test_autotype.c" "$APP/vault/autotype.c" "$APP/otp/otp_entry.c" "$APP/otp/otp.c" "$SHIM" \
  -lcrypto -o "$OUT/test_autotype"
"$OUT/test_autotype"
