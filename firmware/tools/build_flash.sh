#!/usr/bin/env bash
# Build firmware/inkvault_cmake and (optionally) flash it to the NUCLEO-C5A3ZG.
#
#   tools/build_flash.sh          build only
#   tools/build_flash.sh flash    build, flash (flash memory only), verify, reset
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

if [ "${1:-}" = "flash" ]; then
  PROG=$(ls -d "$HOME"/.local/share/stm32cube/bundles/programmer/*/bin/STM32_Programmer_CLI 2>/dev/null | sort -V | tail -1)
  [ -n "$PROG" ] || { echo "STM32_Programmer_CLI not found (cube bundle install programmer)" >&2; exit 1; }
  "$PROG" -c port=SWD mode=UR -w "$BUILD/inkvault.elf" -v -rst
fi
