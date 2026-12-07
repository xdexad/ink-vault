#!/usr/bin/env bash
# Build and run the vault and RAM disk host tests (native gcc).
# Usage: firmware/tests/host/run_vault_ramdisk.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$HERE/../../inkvault_cmake/app"
OUT="${TMPDIR:-/tmp}/inkvault_host_tests"
mkdir -p "$OUT"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub_vault" -I"$APP/vault" -I"$APP/storage" -I"$APP/crypto" \
  "$HERE/test_vault.c" "$APP/vault/vault.c" "$APP/storage/crc32.c" -o "$OUT/test_vault"
"$OUT/test_vault"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub_ramdisk" -I"$APP" -I"$APP/usb" -I"$APP/crypto" -I"$APP/vault" \
  "$HERE/test_ramdisk.c" "$APP/ramdisk.c" -o "$OUT/test_ramdisk"
"$OUT/test_ramdisk"
