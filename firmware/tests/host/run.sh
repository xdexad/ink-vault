#!/usr/bin/env bash
# Build and run the host unit tests (native gcc). Usage: firmware/tests/host/run.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
APP="$HERE/../../inkvault_cmake/app"
OUT="${TMPDIR:-/tmp}/inkvault_host_tests"
mkdir -p "$OUT"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub" -I"$APP/usb" \
  "$HERE/test_usb.c" "$APP/usb/usb_keymap.c" "$APP/usb/usb_desc.c" -o "$OUT/test_usb"
gcc -std=c11 -Wall -Wextra -Werror -DINKVAULT_CCID=1 -I"$HERE/stub" -I"$APP/usb" -I"$APP/ccid" \
  "$HERE/test_usb.c" "$APP/usb/usb_keymap.c" "$APP/usb/usb_desc.c" -o "$OUT/test_usb_ccid"
"$OUT/test_usb_ccid"
"$OUT/test_usb"
gcc -std=gnu11 -Wall -Wextra -Werror -include "$HERE/stub/floor_test.h" -I"$HERE/../../bootloader" \
  "$HERE/test_floor.c" "$HERE/../../bootloader/boot_floor.c" -o "$OUT/test_floor"
"$OUT/test_floor"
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
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/ui" \
  "$HERE/test_list_sort.c" "$APP/ui/list_sort.c" -o "$OUT/test_list_sort"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/ui" \
  "$HERE/test_fp_art.c" "$APP/ui/fp_art.c" -o "$OUT/test_fp_art"
"$OUT/test_fp_art"
"$OUT/test_list_sort"
gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I"$APP/link" \
  "$HERE/test_host_page.c" "$APP/link/host_page.c" -o "$OUT/test_host_page"
"$OUT/test_host_page"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/link" \
  "$HERE/test_fill_policy.c" "$APP/link/fill_policy.c" -o "$OUT/test_fill_policy"
"$OUT/test_fill_policy"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/games" \
  "$HERE/test_stack.c" "$APP/games/stack_logic.c" -o "$OUT/test_stack"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub_vault" -I"$APP/vault" -I"$APP/crypto" \
  "$HERE/test_pwcheck.c" "$APP/vault/pwcheck.c" "$APP/vault/pwscan.c" -o "$OUT/test_pwcheck"
"$OUT/test_pwcheck"
"$OUT/test_stack"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/games" \
  "$HERE/test_firewall.c" "$APP/games/firewall_logic.c" -o "$OUT/test_firewall"
"$OUT/test_firewall"
gcc -std=c11 -Wall -Wextra -Werror -I"$APP/games" \
  "$HERE/test_defrag.c" "$APP/games/defrag_logic.c" -o "$OUT/test_defrag"
"$OUT/test_defrag"
# -O2: the scripted player searches the grid three times per step
gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$APP/games" \
  "$HERE/test_worm.c" "$APP/games/worm_logic.c" -o "$OUT/test_worm"
# -O2: the scripted player looks two pushes ahead
gcc -std=c11 -O2 -Wall -Wextra -Werror -I"$APP/games" \
  "$HERE/test_packer.c" "$APP/games/packer_logic.c" -o "$OUT/test_packer"
"$OUT/test_packer"
"$OUT/test_worm"
# smart-card mode (CCID + PIV): needs libssl-dev for the test platform's crypto
if [ -f /usr/include/openssl/ec.h ]; then "$HERE/run_ccid.sh"; else echo "test_ccid: skipped (no libssl-dev)"; fi
# Device state: PIN counter / wipe, USB drive gate, HOTP/TOTP, manual typing
"$HERE/run_vault_drive.sh"
"$HERE/run_otp_autotype.sh"
# SET_TIME trust rules: the real link_vault_time_check() cut out of link_vault.c
awk '/^bool link_vault_time_check\(/{f=1} f{print} f&&/^}/{exit}' "$APP/link/link_vault.c" > "$OUT/time_check_extract.inc"
[ -s "$OUT/time_check_extract.inc" ] || { echo "FAIL: link_vault_time_check() not found in link_vault.c"; exit 1; }
gcc -std=c11 -Wall -Wextra -Werror -I"$OUT" -I"$APP/link" -I"$APP" -I"$APP/vault" \
  "$HERE/test_time_budget.c" -o "$OUT/test_time_budget"
"$OUT/test_time_budget"
# The kernel's own confirmation (kconfirm.c, copied so that its includes come from stub_kconfirm)
cp "$APP/kconfirm.c" "$OUT/kconfirm_copy.c"
gcc -std=c11 -Wall -Wextra -Werror -I"$HERE/stub_kconfirm" -I"$APP" \
  "$HERE/test_kconfirm.c" "$OUT/kconfirm_copy.c" -o "$OUT/test_kconfirm"
"$OUT/test_kconfirm"
