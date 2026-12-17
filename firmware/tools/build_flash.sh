#!/usr/bin/env bash
# Build firmware/inkvault_cmake and (optionally) flash it to the NUCLEO-C5A3ZG.
#
#   tools/build_flash.sh            build only
#   tools/build_flash.sh flash      build, flash over ST-LINK (SWD): bootloader + signed application, verify, reset
#   tools/build_flash.sh flash-usb  build, send the signed image over USB to the InkVault bootloader (update mode:
#                                   settings -> update on the device, or the running firmware is asked over the
#                                   link and the owner holds B4; or B1 + B4 held at power-up); no ST-LINK needed.
#                                   The bootloader is not changed this way.
#   tools/build_flash.sh rom-usb    build, write bootloader + application with ST's ROM DFU bootloader (device in
#                                   ROM DFU already: BOOT0, or `dfu rom` on a development build); dfu-util or
#                                   STM32_Programmer_CLI
# Every build also writes, next to inkvault.elf: inkvault_boot.elf (bootloader), inkvault.ivfw (signed update
# file), inkvault_full.hex / _full.bin (bootloader + manifest + application), inkvault_boot.ivbl (the bootloader
# alone, signed, for the firmware's bootloader self-update). Signing: SIGN_KEY=<pem> (default:
# the public development key, firmware/tools/fw_sign.py); BOOT_RELEASE=1 builds the release bootloader;
# BOOT_VERSION=n (tests only) gives the bootloader another version number.
#   tools/build_flash.sh reset      hardware reset over ST-LINK, no build (also wakes from Standby)
#   SECURE=OFF tools/build_flash.sh ... without the encrypted link (default ON)
#   FLOW=ON tools/build_flash.sh ...   with the sign-in flow grant (default OFF)
#   NEWPW=ON tools/build_flash.sh ...  with the change-password flow (default OFF)
#   CCID=ON tools/build_flash.sh ...   with the USB smart-card reader (CCID + PIV, default OFF)
#   FIDO=ON tools/build_flash.sh ...   with the FIDO2 security key (passkeys over USB HID, default OFF;
#                                      with CCID=ON only in the DEMO=1 build: the console's endpoints)
#   GAMES=ON tools/build_flash.sh ...  with the games in the main menu (falling blocks, firewall, defrag, worm, packer; default OFF)
#   DEMO=1 tools/build_flash.sh ... demo build (no USB debug console, no development commands on
#                                   the UART console) in build/demo_GCC_NUCLEO-C5A3ZG
#   FLASH_ELF=<file> tools/build_flash.sh flash   no build: flash that file (a _full.hex from a release package,
#                                   or an .ivfw for flash-usb)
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
  case "$FLASH_ELF" in
    *.hex) IMG="$FLASH_ELF"; IVFW="" ;;
    *.ivfw) IVFW="$FLASH_ELF"; IMG="" ;;
    *) [ "$(head -c 4 "$FLASH_ELF" | tail -c 3)" = "ELF" ] || { echo "FLASH_ELF: not an ELF, .hex or .ivfw file: $FLASH_ELF" >&2; exit 1; }
       IMG="$FLASH_ELF"; IVFW="" ;;
  esac
  [ -n "${1:-}" ] || { echo "FLASH_ELF needs a mode (flash, flash-usb or reset)" >&2; exit 1; }
elif [ "${1:-}" != reset ]; then
IMG="$BUILD/inkvault_full.hex"
# A build directory configured from another checkout of the repository: configure it again for this one.
if [ -f "$BUILD/CMakeCache.txt" ] &&
   ! grep -qxF "CMAKE_HOME_DIRECTORY:INTERNAL=$(cd "$SRC" && pwd -P)" "$BUILD/CMakeCache.txt"; then
  rm -rf "$BUILD/CMakeCache.txt" "$BUILD/CMakeFiles"
fi
IVFW="$BUILD/inkvault.ivfw"
cmake -S "$SRC" -B "$BUILD" -G Ninja -DCMAKE_BUILD_TYPE=debug_GCC_NUCLEO-C5A3ZG -DTOOLCHAIN_FILE=GCC.14.3.1.cmake -DINKVAULT_DEMO_BUILD=$DEMO_OPT \
  -DINKVAULT_BOOT_RELEASE="$([ "${BOOT_RELEASE:-0}" = 1 ] && echo ON || echo OFF)" -DINKVAULT_BOOT_VERSION="${BOOT_VERSION:-}" \
  -DINKVAULT_SECURE_LINK="${SECURE:-ON}" -DINKVAULT_FLOW_GRANT="${FLOW:-OFF}" -DINKVAULT_NEW_PASSWORD="${NEWPW:-OFF}" -DINKVAULT_CCID="${CCID:-OFF}" -DINKVAULT_FIDO="${FIDO:-OFF}" -DINKVAULT_GAMES="${GAMES:-OFF}" >/dev/null
ninja -C "$BUILD"
arm-none-eabi-size "$BUILD/inkvault.elf" "$BUILD/inkvault_boot.elf"
# Privilege split: application code reaches kernel code only through the SVC gate.
python3 "$(dirname "$0")/check_kapi.py" "$BUILD"
# Signed update file and the full image (bootloader + manifest + application).
python3 "$HERE/fw_sign.py" sign --app "$BUILD/inkvault.elf" --boot "$BUILD/inkvault_boot.elf" --out "$BUILD" \
  ${SIGN_KEY:+--key "$SIGN_KEY"} $([ "$DEMO_OPT" = OFF ] && echo --dev-image)
# The bootloader alone, signed for the firmware's self-update (inkvault_boot.ivbl, app/bootupd.h).
python3 "$HERE/fw_sign.py" sign-boot --boot "$BUILD/inkvault_boot.elf" --out "$BUILD" ${SIGN_KEY:+--key "$SIGN_KEY"}
fi

MODE="${1:-}"
[ -z "$MODE" ] && exit 0
# A shared test board (several users or sessions) needs the lock (firmware/tools/board_lock.sh) held by $IV_LOCK_OWNER;
# a single user without a lock directory (board_lock.sh) and without IV_LOCK_OWNER just flashes.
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
    # Signed update through the InkVault bootloader; the running firmware is asked for update mode (hold B4).
    [ -n "${IVFW:-}" ] || { echo "flash-usb needs an .ivfw (FLASH_ELF=<file>.ivfw, or a build)" >&2; exit 1; }
    (cd "$HERE/../../host" && python3 -m inkvault_agent.link update "$IVFW")
    ;;
  rom-usb)
    # ST's ROM DFU bootloader (BOOT0 or `dfu rom`): writes bootloader + manifest + application from 0x08000000.
    case "$IMG" in *.hex) ;; *) echo "rom-usb needs a _full.hex (a build or FLASH_ELF=<file>_full.hex)" >&2; exit 1 ;; esac
    DFU_UTIL=$(command -v dfu-util || true)
    [ -n "$PROG" ] || [ -n "$DFU_UTIL" ] || { echo "rom-usb needs STM32_Programmer_CLI or dfu-util" >&2; exit 1; }
    lsusb -d 0483:df11 >/dev/null 2>&1 || { echo "no ROM DFU device (0483:df11): BOOT0, or 'dfu rom' on a development build" >&2; exit 1; }
    if [ -n "$PROG" ]; then
      "$PROG" -c port=usb1 -w "$IMG" -v -g 0x08000000
    else
      # dfu-util speaks ST's DfuSe: write the image at the start of the flash (only the pages it covers are
      # erased, so the vault in bank 2 stays), read it back and compare, then "leave" starts the bootloader.
      tmp=$(mktemp -d)
      trap 'rm -rf "$tmp"' EXIT
      BIN="${IMG%.hex}.bin"
      [ -f "$BIN" ] || arm-none-eabi-objcopy -I ihex -O binary --gap-fill 0xFF "$IMG" "$BIN"
      size=$(stat -c %s "$BIN")
      "$DFU_UTIL" -d 0483:df11 -a 0 -s 0x08000000 -D "$BIN"
      "$DFU_UTIL" -d 0483:df11 -a 0 -s "0x08000000:$size" -U "$tmp/back.bin" >/dev/null
      cmp -s "$BIN" "$tmp/back.bin" || { echo "DFU verify FAILED: read-back differs" >&2; exit 1; }
      echo "DFU verify: $size bytes read back, identical"
      # Leave the bootloader without writing again: a 4-byte read with "leave" (DfuSe GO); the status read
      # after it fails because the device is gone already, so its exit code means nothing.
      "$DFU_UTIL" -d 0483:df11 -a 0 -s 0x08000000:4:leave -U "$tmp/leave.bin" >/dev/null 2>&1 || true
      for _ in $(seq 1 50); do
        lsusb -d 0483:df11 >/dev/null 2>&1 || break
        sleep 0.2
      done
      ! lsusb -d 0483:df11 >/dev/null 2>&1 || { echo "the ROM bootloader did not start the firmware" >&2; exit 1; }
    fi
    # The ROM bootloader resets the RTC: set the clock again over the link.
    for _ in $(seq 1 40); do
      python3 "$HERE/inkvault_link.py" time sync 2>/dev/null && break
      sleep 0.25
    done
    ;;
  *)
    echo "usage: $0 [flash|flash-usb|rom-usb|reset]" >&2
    exit 1
    ;;
esac
