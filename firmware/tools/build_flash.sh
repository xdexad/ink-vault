#!/usr/bin/env bash
# Build firmware/inkvault_cmake and (optionally) flash it to the NUCLEO-C5A3ZG.
#
#   tools/build_flash.sh            build only
#   tools/build_flash.sh flash      build, flash over ST-LINK (SWD), verify, reset
#   tools/build_flash.sh flash-usb  build, flash over USB (ROM DFU bootloader), verify, run; no ST-LINK needed.
#                                   The device enters DFU from settings -> update (PIN), or the running
#                                   firmware is asked over the link (hold B4 on the device). With
#                                   STM32_Programmer_CLI, else with dfu-util (DfuSe) and arm-none-eabi-objcopy.
#                                   (needs INKVAULT_DFU_ENTRY=1, see app/boot_dfu.h)
#   tools/build_flash.sh reset      build, hardware reset over ST-LINK (also wakes from Standby)
#   SECURE=OFF tools/build_flash.sh ... without the encrypted link (default ON)
#   FLOW=ON tools/build_flash.sh ...   with the sign-in flow grant (default OFF)
#   NEWPW=ON tools/build_flash.sh ...  with the change-password flow (default OFF)
#   CCID=ON tools/build_flash.sh ...   with the USB smart-card reader (CCID + PIV, default OFF)
#   GAMES=ON tools/build_flash.sh ...  with the games in the main menu (falling blocks, firewall, defrag, worm, packer; default OFF)
#   DEMO=1 tools/build_flash.sh ... demo build (no USB debug console, no development commands on
#                                   the UART console) in build/demo_GCC_NUCLEO-C5A3ZG
#   FLASH_ELF=<file> tools/build_flash.sh flash|reset   no build: flash that ELF (e.g. from a release package);
#                                   reset just resets
#
# Never writes option bytes / RDP (RDP level 2 is irreversible and would lock the board for good).
# flash / flash-usb / reset need the board lock: IV_LOCK_OWNER=<name> after
# `firmware/tools/board_lock.sh acquire <name> <reason>`.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/../inkvault_cmake"
if [ "${DEMO:-0}" = "1" ]; then
  BUILD="${BUILD_DIR:-$SRC/build/demo_GCC_NUCLEO-C5A3ZG}"
  DEMO_OPT=ON
else
  BUILD="${BUILD_DIR:-$SRC/build/debug_GCC_NUCLEO-C5A3ZG}"
  DEMO_OPT=OFF
fi

# Toolchain: prefer arm-none-eabi-gcc in PATH, else the one bundled with STM32CubeIDE.
if ! command -v arm-none-eabi-gcc >/dev/null; then
  GCC_BIN=$(ls -d /opt/st/stm32cubeide_*/plugins/com.st.stm32cube.ide.mcu.externaltools.gnu-tools-for-stm32.*.linux64_*/tools/bin 2>/dev/null | sort | tail -1)
  [ -n "$GCC_BIN" ] || { echo "arm-none-eabi-gcc not found" >&2; exit 1; }
  export PATH="$GCC_BIN:$PATH"
fi

if [ -n "${FLASH_ELF:-}" ]; then
  [ -f "$FLASH_ELF" ] || { echo "FLASH_ELF: no such file: $FLASH_ELF" >&2; exit 1; }
  [ "$(head -c 4 "$FLASH_ELF" | tail -c 3)" = "ELF" ] || { echo "FLASH_ELF: not an ELF file: $FLASH_ELF" >&2; exit 1; }
  IMG="$FLASH_ELF"
  [ -n "${1:-}" ] || { echo "FLASH_ELF needs a mode (flash, flash-usb or reset)" >&2; exit 1; }
else
IMG="$BUILD/inkvault.elf"
cmake -S "$SRC" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=debug_GCC_NUCLEO-C5A3ZG -DTOOLCHAIN_FILE=GCC.14.3.1.cmake -DINKVAULT_DEMO_BUILD=$DEMO_OPT \
  -DINKVAULT_SECURE_LINK="${SECURE:-ON}" -DINKVAULT_FLOW_GRANT="${FLOW:-OFF}" -DINKVAULT_NEW_PASSWORD="${NEWPW:-OFF}" -DINKVAULT_CCID="${CCID:-OFF}" -DINKVAULT_GAMES="${GAMES:-OFF}" >/dev/null
ninja -C "$BUILD"
arm-none-eabi-size "$BUILD/inkvault.elf"
# Privilege split: application code reaches kernel code only through the SVC gate.
python3 "$(dirname "$0")/check_kapi.py" "$BUILD"
fi

MODE="${1:-}"
[ -z "$MODE" ] && exit 0
# A shared test board (several users or sessions) needs the lock (firmware/tools/board_lock.sh) held by $IV_LOCK_OWNER;
# a single user without <repo>/.board_lock/ and without IV_LOCK_OWNER just flashes.
"$HERE/board_lock.sh" check "${IV_LOCK_OWNER:-}" || exit 1
PROG=$(command -v STM32_Programmer_CLI || true)
[ -n "$PROG" ] || PROG=$(ls -d "$HOME"/.local/share/stm32cube/bundles/programmer/*/bin/STM32_Programmer_CLI 2>/dev/null | sort -V | tail -1 || true)
# Without STM32CubeProgrammer (e.g. on an ARM64 test host): ST's OpenOCD fork with the stm32c5x target and the
# stldr flash loaders (OPENOCD=<path>, default /opt/openocd-st/bin/openocd), board file tools/openocd/nucleo-c5a3.cfg.
OCD=""
if [ -z "$PROG" ]; then
  OCD="${OPENOCD:-}"
  [ -n "$OCD" ] || { [ -x /opt/openocd-st/bin/openocd ] && OCD=/opt/openocd-st/bin/openocd; }
  [ -n "$OCD" ] || [ "$MODE" = flash-usb ] || { echo "neither STM32_Programmer_CLI (PATH or the STM32Cube bundle) nor ST's OpenOCD (OPENOCD=…) found" >&2; exit 1; }
fi
ocd() { "$OCD" -f "$HERE/openocd/nucleo-c5a3.cfg" "$@" -c exit; }
# Pulse NRST from the ST-LINK. In Standby the core is powered down: a software reset (AIRCR) cannot reach it and
# "reset halt" times out, a pin reset wakes it.
# If the debug port does not answer even then, connect while NRST is held low. Never fails by itself: the
# programming step that follows reports a board it cannot reach.
wake() {
  ocd -c "reset_config srst_only srst_nogate" -c init -c "reset run" >/dev/null 2>&1 ||
    ocd -c "reset_config srst_only srst_nogate connect_assert_srst" -c init -c "reset run" >/dev/null 2>&1 || true
  sleep 1
}

case "$MODE" in
  flash)
    if [ -n "$OCD" ]; then
      # Flash memory only (the stldr driver refuses option bytes); erase only the sectors the image needs.
      # FLASH_ACR.EMPTY (bit 16) is latched at power-on: set, the chip keeps booting the ROM bootloader after
      # flashing an erased chip. It is a runtime register (not an option byte); clear it before the reset.
      wake
      ocd -c init -c "reset halt" -c "flash write_image erase $IMG" -c "verify_image $IMG" \
        -c "mww 0x40022000 [expr {[mrw 0x40022000] & ~0x10000}]" -c "reset run"
    else
      "$PROG" -c port=SWD mode=UR -w "$IMG" -v -rst
    fi
    ;;
  reset)
    # Hardware reset over ST-LINK, no programming (also wakes the chip from Standby).
    if [ -n "$OCD" ]; then
      ocd -c "reset_config srst_only srst_nogate" -c init -c "reset run" ||
        ocd -c "reset_config srst_only srst_nogate connect_assert_srst" -c init -c "reset run"
    else
      "$PROG" -c port=SWD mode=UR -rst
    fi
    ;;
  flash-usb)
    DFU_UTIL=$(command -v dfu-util || true)
    [ -n "$PROG" ] || [ -n "$DFU_UTIL" ] || { echo "flash-usb needs STM32_Programmer_CLI or dfu-util" >&2; exit 1; }
    if ! lsusb -d 0483:df11 >/dev/null 2>&1; then
      echo "confirm UPDATE FIRMWARE? on the device: hold B4" >&2
      python3 "$HERE/inkvault_link.py" dfu || { echo "device did not enter DFU" >&2; exit 1; }
      for _ in $(seq 1 50); do
        lsusb -d 0483:df11 >/dev/null 2>&1 && break
        sleep 0.2
      done
      lsusb -d 0483:df11 >/dev/null 2>&1 || { echo "DFU device 0483:df11 did not appear" >&2; exit 1; }
    fi
    # Flash memory only (never option bytes), then start the application.
    if [ -n "$PROG" ]; then
      "$PROG" -c port=usb1 -w "$IMG" -v -g 0x08000000
    else
      # dfu-util speaks ST's DfuSe: write the image at the start of the flash (only the pages it covers are
      # erased, so the vault in bank 2 stays), read it back and compare, then "leave" starts the application.
      tmp=$(mktemp -d)
      trap 'rm -rf "$tmp"' EXIT
      arm-none-eabi-objcopy -O binary "$IMG" "$tmp/fw.bin"
      size=$(stat -c %s "$tmp/fw.bin")
      "$DFU_UTIL" -d 0483:df11 -a 0 -s 0x08000000 -D "$tmp/fw.bin"
      "$DFU_UTIL" -d 0483:df11 -a 0 -s "0x08000000:$size" -U "$tmp/back.bin" >/dev/null
      cmp -s "$tmp/fw.bin" "$tmp/back.bin" || { echo "DFU verify FAILED: read-back differs" >&2; exit 1; }
      echo "DFU verify: $size bytes read back, identical"
      # Leave the bootloader without writing again: a 4-byte read with "leave" (DfuSe GO); the status read
      # after it fails because the device is gone already, so its exit code means nothing.
      "$DFU_UTIL" -d 0483:df11 -a 0 -s 0x08000000:4:leave -U "$tmp/leave.bin" >/dev/null 2>&1 || true
      for _ in $(seq 1 50); do
        lsusb -d 0483:df11 >/dev/null 2>&1 || break
        sleep 0.2
      done
      ! lsusb -d 0483:df11 >/dev/null 2>&1 || { echo "the bootloader did not start the application" >&2; exit 1; }
    fi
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
