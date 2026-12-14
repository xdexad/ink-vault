#!/usr/bin/env bash
# Build the firmware release: release/dist/inkvault-firmware-<version>.tar.gz (+ .sha256).
#
#   release/firmware.sh            version from firmware/inkvault_cmake/app/version.h
#
# Two builds with firmware/tools/build_flash.sh (no flashing): release/ = DEMO=1 GAMES=ON (no USB debug console,
# no development commands on the UART console) with the release bootloader, dev/ = GAMES=ON (development console)
# with the development bootloader. Both signed with the release key (SIGN_KEY, default release/keys/
# release_signing_key.pem, never in the repository): <name>_full.hex (bootloader + manifest + application, for
# the ST-LINK), <name>.ivfw (signed update file for USB), <name>_boot.ivbl (the bootloader for the firmware's
# self-update), <name>.elf (application, no debug information: it
# would carry this machine's paths). Plus SHA256SUMS and FLASHING.txt. Build options from the caller's
# environment are ignored (only the two sets above). The build
# refuses if this machine's home path is left in any file, or if a build has a
# compiler warning. Needs bash, coreutils, tar, gzip, sha256sum and the ARM toolchain build_flash.sh finds.
#
#   PREBUILT=DIR release/firmware.sh
#       signs builds made elsewhere (e.g. on the development host, so the release key stays on this computer):
#       DIR/release and DIR/dev each hold inkvault.elf, inkvault_boot.elf and build.log of
#       "DEMO=1 GAMES=ON BOOT_RELEASE=1" and "GAMES=ON" (firmware/tools/build_flash.sh with BUILD_DIR=...).
#       Nothing is compiled here; the same warning and home-path checks apply (any /home/ path).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^#define FW_VERSION  *"\(.*\)"/\1/p' "$ROOT/firmware/inkvault_cmake/app/version.h")}"
[ -n "$VERSION" ] || { echo "firmware: no FW_VERSION in version.h" >&2; exit 1; }
NAME="inkvault-firmware-$VERSION"
DIST="$ROOT/release/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/$NAME"
SIGN_KEY="${SIGN_KEY:-$ROOT/release/keys/release_signing_key.pem}"
[ -f "$SIGN_KEY" ] || { echo "firmware: no release signing key at $SIGN_KEY (SIGN_KEY=...)" >&2; exit 1; }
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
    if [ -n "${PREBUILT:-}" ]; then
        local pre="$PREBUILT/$dir"
        for f in inkvault.elf inkvault_boot.elf build.log; do
            [ -f "$pre/$f" ] || { echo "firmware: $pre/$f missing" >&2; exit 1; }
        done
        cp "$pre/build.log" "$log"
        mkdir -p "$out"
        cp "$pre/inkvault.elf" "$pre/inkvault_boot.elf" "$out/"
        local devimg=""
        case " $* " in *" DEMO=1 "*) ;; *) devimg="--dev-image" ;; esac
        python3 "$ROOT/firmware/tools/fw_sign.py" sign --app "$out/inkvault.elf" --boot "$out/inkvault_boot.elf" \
            --out "$out" --key "$SIGN_KEY" $devimg >>"$log" 2>&1 ||
            { tail -5 "$log" >&2; echo "firmware: signing the $dir build failed" >&2; exit 1; }
        python3 "$ROOT/firmware/tools/fw_sign.py" sign-boot --boot "$out/inkvault_boot.elf" --out "$out" \
            --key "$SIGN_KEY" >>"$log" 2>&1 ||
            { tail -5 "$log" >&2; echo "firmware: signing the $dir bootloader failed" >&2; exit 1; }
    elif ! env -u SECURE -u FLOW -u NEWPW -u CCID -u DEMO -u GAMES -u FLASH_ELF -u BOOT_RELEASE "$@" BUILD_DIR="$out" \
         SIGN_KEY="$SIGN_KEY" "$ROOT/firmware/tools/build_flash.sh" >"$log" 2>&1; then
        tail -20 "$log" >&2; echo "firmware: the $dir build failed" >&2; exit 1
    fi
    if [ -n "${PREBUILT:-}" ] && ! grep -q "BOOT_RELEASE=1\|release bootloader" "$log" && [ "$dir" = release ]; then
        echo "firmware: $PREBUILT/release/build.log does not show a release bootloader build" >&2; exit 1
    fi
    if grep -q "warning:" "$log"; then
        grep "warning:" "$log" | head -5 >&2; echo "firmware: the $dir build has warnings" >&2; exit 1
    fi
    local base="inkvault-$VERSION$suffix"
    arm-none-eabi-objcopy --strip-debug "$out/inkvault.elf" "$PKG/$dir/$base.elf"
    cp "$out/inkvault_full.hex" "$PKG/$dir/${base}_full.hex"
    cp "$out/inkvault.ivfw" "$PKG/$dir/$base.ivfw"
    cp "$out/inkvault_boot.ivbl" "$PKG/$dir/${base}_boot.ivbl"
    python3 "$ROOT/firmware/tools/fw_sign.py" check "$PKG/$dir/$base.ivfw" --key "$SIGN_KEY" >"$log.check" ||
        { cat "$log.check" >&2; echo "firmware: the $dir update file does not check" >&2; exit 1; }
}
build release "" DEMO=1 GAMES=ON BOOT_RELEASE=1
build dev "-dev" GAMES=ON

cat > "$PKG/FLASHING.txt" <<EOF
InkVault firmware $VERSION for the NUCLEO-C5A3ZG (STM32C5A3ZGT6)
https://github.com/xdexad/ink-vault

Files
  release/inkvault-${VERSION}_full.hex
      Release bootloader + DEMO=1 build with the games (no USB debug console, no development commands on the
      UART console): the one to use on a device you keep secrets on. The release bootloader takes only images
      signed with the release key, and no development builds.
  release/inkvault-${VERSION}.ivfw
      The same application as a signed update file (USB, no ST-LINK).
  dev/inkvault-${VERSION}-dev_full.hex
      Development bootloader (also takes the public development key) + the development build with the games
      (development console on the ST-LINK UART and USB). Never keep real secrets on it.
  dev/inkvault-${VERSION}-dev.ivfw
      The same as a signed update file.
  release/inkvault-${VERSION}_boot.ivbl, dev/inkvault-${VERSION}-dev_boot.ivbl
      The bootloader alone, signed, for the firmware's bootloader self-update (1.5.0 or later on the device):
      python3 -m inkvault_agent.link boot-update release/inkvault-${VERSION}_boot.ivbl
      The device checks it against the installed bootloader's keys and version and asks for a hold of B4.
  */*.elf
      The applications without debug information (build from the tag for that).
  SHA256SUMS
      Check with: sha256sum -c SHA256SUMS

Release signing key: id $(python3 "$ROOT/firmware/tools/fw_sign.py" pubkey "$SIGN_KEY" | tail -1 | cut -d' ' -f3)
(firmware/bootloader/keys/release.pub.pem in the repository).

Flash bank 1: bootloader 0x08000000 (24 KB + version floor page 0x08006000), manifest 0x08008000, application 0x0800A000. The vault lives in
flash bank 2 and is kept by every way of updating: a vault made with an earlier release opens unchanged.
Make a backup first anyway (menu -> backup words).

A device that already has an InkVault bootloader (1.3.0 or later): update over USB, no ST-LINK:

  python3 -m inkvault_agent.link update release/inkvault-$VERSION.ivfw     (from host/ of the repository)

  The device asks for a hold of B4 (or: settings -> update on the device), restarts into its bootloader, which
  checks the signature before it erases anything. B1 + B4 held while plugging in starts the bootloader's
  update mode without the firmware.

First install (or from 1.2.0 and earlier), over the ST-LINK (CN1), e-paper module connected BEFORE the board is
powered. Either

  STM32_Programmer_CLI -c port=SWD mode=UR -w release/inkvault-${VERSION}_full.hex -v -rst

or ST's OpenOCD (the one with the STM32C5 flash loader), with firmware/tools/openocd/nucleo-c5a3.cfg:

  openocd -f nucleo-c5a3.cfg -c init -c "reset halt" \\
          -c "flash write_image erase release/inkvault-${VERSION}_full.hex" \\
          -c "verify_image release/inkvault-${VERSION}_full.hex" -c "reset run" -c exit

or, from a checkout of the repository, this file as it is (no build):

  FLASH_ELF=release/inkvault-${VERSION}_full.hex firmware/tools/build_flash.sh flash

All of them write the application flash only. Never write option bytes or readout protection for this
firmware: InkVault does not need them, and RDP level 2 cannot be undone. (Locking the bootloader pages with
write protection — WRP group 0 only, docs/HARDENING.md section 4 — and setting RDP is the owner's decision for a
finished device; it is not needed to use it.)

What is new: CHANGELOG.md in the repository.
EOF

(cd "$PKG" && sha256sum release/* dev/* > SHA256SUMS)

# privacy gate: nothing of this machine in the package (strings of the binaries included)
user="$(id -un)"
for f in $(find "$PKG" -type f); do
    if LC_ALL=C grep -a -q -e "$HOME" -e "/home/$user" "$f" ||
       { [ -n "${PREBUILT:-}" ] && LC_ALL=C grep -a -q -e "/home/" "$f"; }; then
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
