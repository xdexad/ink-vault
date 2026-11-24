#!/usr/bin/env bash
# Build firmware/inkvault_cmake and (optionally) flash it to the NUCLEO-C5A3ZG.
#
#   tools/build_flash.sh            build only
#   tools/build_flash.sh flash      build, flash over ST-LINK (SWD), verify, reset
#   tools/build_flash.sh flash-usb  build, flash over USB (ROM DFU bootloader), verify, run
#                                   the running firmware is asked to enter DFU first
#                                   (needs INKVAULT_DFU_ENTRY=1, see app/boot_dfu.h)
#   tools/build_flash.sh reset      build, hardware reset over ST-LINK (also wakes from Standby)
#
# Never writes option bytes / RDP.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/../inkvault_cmake"
BUILD="${BUILD_DIR:-$SRC/build/debug_GCC_NUCLEO-C5A3ZG}"

# Toolchain: prefer arm-none-eabi-gcc in PATH, else the one bundled with STM32CubeIDE.
if ! command -v arm-none-eabi-gcc >/dev/null; then
  GCC_BIN=$(ls -d /opt/st/stm32cubeide_*/plugins/com.st.stm32cube.ide.mcu.externaltools.gnu-tools-for-stm32.*.linux64_*/tools/bin 2>/dev/null | sort | tail -1)
  [ -n "$GCC_BIN" ] || { echo "arm-none-eabi-gcc not found" >&2; exit 1; }
  export PATH="$GCC_BIN:$PATH"
fi

cmake -S "$SRC" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=debug_GCC_NUCLEO-C5A3ZG -DTOOLCHAIN_FILE=GCC.14.3.1.cmake >/dev/null
ninja -C "$BUILD"
arm-none-eabi-size "$BUILD/inkvault.elf"

MODE="${1:-}"
[ -z "$MODE" ] && exit 0
PROG=$(ls -d "$HOME"/.local/share/stm32cube/bundles/programmer/*/bin/STM32_Programmer_CLI 2>/dev/null | sort -V | tail -1)
[ -n "$PROG" ] || { echo "STM32_Programmer_CLI not found (cube bundle install programmer)" >&2; exit 1; }

case "$MODE" in
  flash)
    "$PROG" -c port=SWD mode=UR -w "$BUILD/inkvault.elf" -v -rst
    ;;
  reset)
    # Hardware reset over ST-LINK, no programming (also wakes the chip from Standby).
    "$PROG" -c port=SWD mode=UR -rst
    ;;
  flash-usb)
    if ! lsusb -d 0483:df11 >/dev/null 2>&1; then
      python3 "$HERE/inkvault_link.py" dfu || { echo "device did not enter DFU" >&2; exit 1; }
      for _ in $(seq 1 50); do
        lsusb -d 0483:df11 >/dev/null 2>&1 && break
        sleep 0.2
      done
      lsusb -d 0483:df11 >/dev/null 2>&1 || { echo "DFU device 0483:df11 did not appear" >&2; exit 1; }
    fi
    # Flash memory only (never option bytes), then start the application.
    "$PROG" -c port=usb1 -w "$BUILD/inkvault.elf" -v -g 0x08000000
    # The ROM bootloader resets the RTC: set the clock again over the link.
    for _ in $(seq 1 40); do
      python3 "$HERE/inkvault_link.py" time sync 2>/dev/null && break
      sleep 0.25
    done
    ;;
  *)
    echo "usage: $0 [flash|flash-usb|reset]" >&2
    exit 1
    ;;
esac
