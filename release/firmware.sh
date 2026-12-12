#!/usr/bin/env bash
# Build the firmware release: release/dist/inkvault-firmware-<version>.tar.gz (+ .sha256).
#
#   release/firmware.sh            version from firmware/inkvault_cmake/app/version.h
#
# Two builds with firmware/tools/build_flash.sh (no flashing): release/ = DEMO=1 GAMES=ON (no USB debug console,
# no development commands on the UART console), dev/ = GAMES=ON (development console). Each as .elf/.bin/.hex;
# the .elf files lose their debug information (it would carry this machine's paths). Plus SHA256SUMS and
# FLASHING.txt. Build options from the caller's environment are ignored (only the two sets above). The build
# refuses if this machine's home path is left in any file, or if a build has a
# compiler warning. Needs bash, coreutils, tar, gzip, sha256sum and the ARM toolchain build_flash.sh finds.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^#define FW_VERSION  *"\(.*\)"/\1/p' "$ROOT/firmware/inkvault_cmake/app/version.h")}"
[ -n "$VERSION" ] || { echo "firmware: no FW_VERSION in version.h" >&2; exit 1; }
NAME="inkvault-firmware-$VERSION"
DIST="$ROOT/release/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/$NAME"
mkdir -p "$PKG/release" "$PKG/dev" "$DIST"
# Toolchain as in build_flash.sh: arm-none-eabi-* in PATH, else the one bundled with STM32CubeIDE.
if ! command -v arm-none-eabi-objcopy >/dev/null; then
    GCC_BIN=$(ls -d /opt/st/stm32cubeide_*/plugins/com.st.stm32cube.ide.mcu.externaltools.gnu-tools-for-stm32.*.linux64_*/tools/bin 2>/dev/null | sort | tail -1)
    [ -n "$GCC_BIN" ] || { echo "firmware: arm-none-eabi-objcopy not found" >&2; exit 1; }
    export PATH="$GCC_BIN:$PATH"
fi

build() {   # build <dir> <env...>: build into $STAGE/b-<dir>, copy the three images to $PKG/<dir>
    local dir="$1" suffix="$2"; shift 2
    local out="$STAGE/b-$dir" log="$STAGE/$dir.log"
    if ! env -u SECURE -u FLOW -u NEWPW -u CCID -u DEMO -u GAMES -u FLASH_ELF "$@" BUILD_DIR="$out" "$ROOT/firmware/tools/build_flash.sh" >"$log" 2>&1; then
        tail -20 "$log" >&2; echo "firmware: the $dir build failed" >&2; exit 1
    fi
    if grep -q "warning:" "$log"; then
        grep "warning:" "$log" | head -5 >&2; echo "firmware: the $dir build has warnings" >&2; exit 1
    fi
    local base="inkvault-$VERSION$suffix" objcopy
    objcopy=arm-none-eabi-objcopy
    "$objcopy" --strip-debug "$out/inkvault.elf" "$PKG/$dir/$base.elf"
    "$objcopy" -O binary "$PKG/$dir/$base.elf" "$PKG/$dir/$base.bin"
    "$objcopy" -O ihex "$PKG/$dir/$base.elf" "$PKG/$dir/$base.hex"
}
build release "" DEMO=1 GAMES=ON
build dev "-dev" GAMES=ON

cat > "$PKG/FLASHING.txt" <<EOF
InkVault firmware $VERSION for the NUCLEO-C5A3ZG (STM32C5A3ZGT6)
https://github.com/xdexad/ink-vault

Files
  release/inkvault-$VERSION.{elf,bin,hex}   DEMO=1 build with the games (GAMES=ON): no USB debug console, no
                                           development commands on the UART console - the one to use on a
                                           device you keep secrets on
  dev/inkvault-$VERSION-dev.{elf,bin,hex}    development build with the games: development console on the
                                           ST-LINK UART and USB
  The .elf files carry no debug information (build from the tag for that).
  SHA256SUMS                               check with: sha256sum -c SHA256SUMS

The .bin starts at 0x08000000 (flash bank 1). The vault lives in flash bank 2 and is kept by an update:
a vault made with an earlier release opens unchanged. Make a backup first anyway (menu -> backup words).

Flash over the ST-LINK (CN1), e-paper module connected BEFORE the board is powered. Either

  STM32_Programmer_CLI -c port=SWD mode=UR -w release/inkvault-$VERSION.elf -v -rst

or ST's OpenOCD (the one with the STM32C5 flash loader), with firmware/tools/openocd/nucleo-c5a3.cfg
from the repository:

  openocd -f nucleo-c5a3.cfg -c init -c "reset halt" \\
          -c "flash write_image erase release/inkvault-$VERSION.elf" \\
          -c "verify_image release/inkvault-$VERSION.elf" -c "reset run" -c exit

  (on a chip that was fully erased before, power-cycle the board once afterwards: until then it starts
  the ROM bootloader; build_flash.sh clears that flag for you)

or, from a checkout of the repository, this file as it is (no build):

  FLASH_ELF=release/inkvault-$VERSION.elf firmware/tools/build_flash.sh flash

or built from the sources at the tag of this release:

  DEMO=1 GAMES=ON firmware/tools/build_flash.sh flash

All of them write the application flash only. Never write option bytes or readout protection for this
firmware: InkVault does not need them, and RDP level 2 cannot be undone.

What is new: CHANGELOG.md in the repository.
EOF

(cd "$PKG" && sha256sum release/* dev/* > SHA256SUMS)

# privacy gate: nothing of this machine in the package (strings of the binaries included)
user="$(id -un)"
for f in $(find "$PKG" -type f); do
    if LC_ALL=C grep -a -q -e "$HOME" -e "/home/$user" "$f"; then
        echo "firmware: $f holds a home path — not packaging" >&2; exit 1
    fi
done

DIRTY="$(git -C "$ROOT" status --porcelain -- firmware 2>/dev/null | head -5 || true)"
if [ -n "$DIRTY" ]; then
    echo "firmware: WARNING — built from a working tree with uncommitted changes (rebuild after the commit):" >&2
    printf '%s\n' "$DIRTY" | sed 's/^/  /' >&2
fi
tar -C "$STAGE" --owner=0 --group=0 --numeric-owner --mtime='2026-11-29 00:00:00' --sort=name \
    -czf "$DIST/$NAME.tar.gz" "$NAME"
(cd "$DIST" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "$DIST/$NAME.tar.gz ($(du -h "$DIST/$NAME.tar.gz" | cut -f1))"
cat "$DIST/$NAME.tar.gz.sha256"
