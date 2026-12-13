#!/usr/bin/env bash
# Build the firmware in every option combination that must stay clean: exit 1 on an error or a warning.
# Prints the size of each image against the 472 KB application slot.
#
#   firmware/tools/build_matrix.sh [BUILD_ROOT]     (default /tmp/inkvault_matrix)
#   firmware/tools/remote.sh matrix                 the same on the development host
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${1:-/tmp/inkvault_matrix}"
SLOT=$((0x80000 - 0xA000))      # application slot: 0x0800A000 .. 0x0807FFFF
SIZE="$(command -v arm-none-eabi-size || true)"

bad=0; i=0
for opts in "" "SECURE=OFF" "CCID=ON FLOW=ON NEWPW=ON GAMES=ON" "FIDO=ON FLOW=ON NEWPW=ON GAMES=ON" "DEMO=1" \
            "DEMO=1 FIDO=ON" "DEMO=1 CCID=ON FIDO=ON FLOW=ON NEWPW=ON GAMES=ON"; do
  i=$((i + 1))
  dir="$OUT/m$i"
  # shellcheck disable=SC2086
  log="$(env $opts BUILD_DIR="$dir" "$ROOT/firmware/tools/build_flash.sh" 2>&1)"; rc=$?
  warn="$(grep -c 'warning:' <<<"$log")"
  use=""
  if [ $rc -eq 0 ] && [ -n "$SIZE" ] && [ -f "$dir/inkvault.elf" ]; then
    read -r text data _ < <("$SIZE" "$dir/inkvault.elf" | tail -1)
    bytes=$((text + data))
    use="$bytes bytes, $((bytes * 100 / SLOT))% of the slot"
  fi
  printf '[%s] rc=%d warnings=%d %s\n' "${opts:-default}" "$rc" "$warn" "$use"
  # The bootloader must fit in WRP group 0 (pages 0-1, 16 KB) so that a final device can write-protect it without
  # the version floor page (docs/HARDENING.md section 4).
  if [ $rc -eq 0 ] && [ -n "$SIZE" ] && [ -f "$dir/inkvault_boot.elf" ]; then
    read -r btext bdata _ < <("$SIZE" "$dir/inkvault_boot.elf" | tail -1)
    bboot=$((btext + bdata))
    if [ "$bboot" -gt 16384 ]; then
      echo "  bootloader $bboot bytes: over the 16 KB of WRP group 0"; bad=1
    elif [ $i -eq 1 ]; then
      echo "  bootloader $bboot bytes of the 16 KB WRP group 0"
    fi
  fi
  if [ $rc -ne 0 ] || [ "$warn" -ne 0 ]; then
    bad=1
    grep -E 'warning:|error:' <<<"$log" | head -8
  fi
done
exit $bad
