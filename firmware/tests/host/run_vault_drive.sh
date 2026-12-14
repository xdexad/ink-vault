#!/usr/bin/env bash
# Build and run the vault, record log and vault drive host tests (native gcc).
# Usage: firmware/tests/host/run_vault_drive.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$HERE/../../inkvault_cmake/app"
OUT="${TMPDIR:-/tmp}/inkvault_host_tests"
mkdir -p "$OUT"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub_vault" -I"$APP/vault" -I"$APP/storage" -I"$APP/crypto" \
  -I"$APP" -I"$APP/gen" \
  "$HERE/test_vault.c" "$APP/vault/vault.c" "$APP/storage/crc32.c" "$APP/settings.c" "$APP/gen/pwgen.c" \
  "$APP/gen/wordlist.c" "$APP/gen/wordlist_eff.c" -lm -o "$OUT/test_vault"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub_vault" -I"$APP/vault" -I"$APP/storage" -I"$APP/crypto" \
  "$HERE/test_vlog.c" "$APP/vault/vlog.c" "$APP/vault/entries.c" "$APP/storage/crc32.c" -o "$OUT/test_vlog"
"$OUT/test_vlog"
"$OUT/test_vault"
gcc -std=c11 -Wall -Wextra -Werror -include "$HERE/stub_vdrive/cycles.h" -I"$HERE/stub_vdrive" -I"$APP" -I"$APP/usb" \
  -I"$APP/crypto" -I"$APP/vault" "$HERE/test_vdrive.c" "$APP/vdrive.c" -o "$OUT/test_vdrive"
"$OUT/test_vdrive"
