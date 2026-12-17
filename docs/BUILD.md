# Building and flashing InkVault

How to build the firmware, put it on a NUCLEO-C5A3ZG and run the tests. Wiring: [HARDWARE.md](HARDWARE.md).
The desktop app is installed separately: [INSTALL.md](INSTALL.md).

## 1. Tools

| Tool | Version | Notes |
|---|---|---|
| Arm GNU Toolchain (`arm-none-eabi-gcc`) | 12.2 or newer | Debian/Ubuntu `gcc-arm-none-eabi`, or the one inside STM32CubeIDE |
| CMake | 3.30 or newer | `pip install cmake` in a venv if the distribution's is older |
| Ninja | any | |
| STM32CubeProgrammer CLI | 2.23 | flashing over ST-LINK or USB DFU (x86-64 and ARM64 Linux builds exist) |
| or: ST's OpenOCD fork | with the `stm32c5x` target | alternative for SWD flashing; board file `firmware/tools/openocd/nucleo-c5a3.cfg` |
| Python 3 + pyserial | | console and link tools; Pillow for screenshots |

Linux x86-64 and ARM64 (for example a Raspberry Pi class computer) both work. Builds have no warnings with
the options below; please keep it that way.

## 2. Build

```bash
firmware/tools/build_flash.sh                 # build only → firmware/inkvault_cmake/build/debug_GCC_NUCLEO-C5A3ZG/inkvault.elf
CCID=ON GAMES=ON firmware/tools/build_flash.sh # with options
```

| Option | Default | What it adds |
|---|---|---|
| `SECURE=OFF` | on | Leaves out the encrypted, paired link to the desktop app (ECDH P-256, six-digit code compared once on the e-paper, AES-256-GCM; paired computers resume after every unlock) |
| `FLOW=ON` | off | Multi-step sign-ins: one confirmation covers the next pages of the same sign-in |
| `NEWPW=ON` | off | Change-password pages: the device generates the new password, types it, and keeps it once you confirm that the site accepted it |
| `CCID=ON` | off | USB smart-card reader with PIV keys made on the device: slots 9A / 9C / 9D, P-256 or P-384, PIN and PUK (SSH, signatures, decryption) |
| `FIDO=ON` | off | FIDO2 security key over USB HID: passkeys and security-key sign-ins (WebAuthn / CTAP 2.0, ES256), each with a B4 hold. With `CCID=ON` it needs `DEMO=1` (the USB debug console and both would need more than the 8 USB endpoints) |
| `GAMES=ON` | off | Games in the main menu: falling blocks, the firewall shooter, defrag, worm and packer (store nothing) |
| `DEMO=1` | off | Demo / release build: no USB debug console, no development commands on the UART console; output in `build/demo_GCC_NUCLEO-C5A3ZG` |

The fill history on the device (CMake `INKVAULT_AUDIT`) is on by default. Hardware set-up (pins, clocks, peripherals) lives in
`firmware/inkvault.ioc2` (STM32CubeMX2); the generated code is checked in, so CubeMX2 is only needed to change it.

## 3. Flash

Connect the e-paper **before** powering the board (its refresh current trips the Nucleo's protection on
hot-plug), then plug the ST-LINK USB (CN1).

```bash
firmware/tools/build_flash.sh flash           # build, flash bootloader + signed firmware over SWD, verify, reset
firmware/tools/build_flash.sh reset           # hardware reset (also wakes the board from Standby)
firmware/tools/build_flash.sh flash-usb       # send the signed firmware over the board's own USB (InkVault bootloader)
firmware/tools/build_flash.sh rom-usb         # bootloader + firmware through ST's ROM DFU (BOOT0): dfu-util or CubeProgrammer
```

Every build makes two programs and signs the firmware (see
[firmware/UPDATE_FORMAT.md](../firmware/UPDATE_FORMAT.md)). The programs:

- `inkvault_boot.elf`: the bootloader at `0x0800 0000`;
- `inkvault.elf`: the firmware at `0x0800 A000`.

The signed outputs:

- `inkvault.ivfw`: the update file;
- `inkvault_full.hex`: bootloader, manifest and firmware in one image, which `flash` writes.

Signing uses the public development key unless `SIGN_KEY=<pem>` names another. `BOOT_RELEASE=1` builds the
release bootloader, which trusts only the release key.

`flash-usb` needs no ST-LINK. The device enters its bootloader's update mode in one of three ways:

- settings → update, after the PIN;
- when the script asks over the link (hold B4 on the device);
- with B1 + B4 held at power-up.

The bootloader is a USB serial port, so the `dialout` group is enough on Linux; no udev rule is needed. It checks
the signature before it erases anything. `flash-usb` cannot change the bootloader itself: only the ST-LINK or
`rom-usb` can.

The script only writes the application flash. It never touches option bytes or readout protection.
The vault lives in flash bank 2 and survives firmware updates.

If the tools run on another computer (for example an ARM64 board that holds the ST-LINK),
`firmware/tools/remote.sh build | flash | reset | uart … | test` copies the working tree there over SSH and runs
the same commands (`IV_HOST=user@host`).

## 4. First start

1. The device shows **no vault yet**. Press **CREATE** (B4) and enter a 6-symbol PIN (hex `0–9 A–F`) twice on the
   shuffled grid. Three wrong PINs later erase the vault.
2. Set the clock for 2FA codes: the desktop app does it on connect, or `python3 firmware/tools/inkvault_link.py
   time sync`.
3. Add entries with the desktop app or `inkvault_link.py`, then menu → **backup words** and make a first backup
   ([BACKUP_FORMAT.md](../firmware/BACKUP_FORMAT.md)).

The board's 32 kHz crystal keeps the time while the board has power; the Nucleo has no backup battery, so after
a power loss the clock must be set again. To trim the crystal (development builds, ST-LINK console):

```bash
python3 firmware/tools/rtc_cal.py settime                    # set the clock to the computer's (within ~2 ms)
python3 firmware/tools/rtc_cal.py measure --minutes 120 --apply   # measure the drift, set `time cal <ppm>`
python3 firmware/tools/rtc_cal.py offset                     # device clock minus computer clock
```

## 5. Consoles (development builds)

- ST-LINK virtual COM port, 115200 baud: `python3 firmware/tools/uart.py cmd "help"`. Commands exercise every
  feature (`info`, `time`, `vault`, `entry`, `press N` / `long N` to emulate the buttons, `fb` for the screen
  buffer, `selftest bench` for crypto speed, `ui draw` for the slowest frame of each screen, `sleep <s>` for
  a timed Standby, `mpu`, `tamp`, `pvd`, `fault`
  with their `test` subcommands for the protection features, …). Secrets are never printed.
- `firmware/tools/fb_png.py out.png` saves the current e-paper picture; `firmware/tools/screens.py` records
  GIFs from scripts (`media/screens/scripts/`).
- `firmware/tools/swd_buttons.py` presses buttons over SWD, also on `DEMO=1` builds.

## 6. Tests

```bash
host/e2e/regress.sh          # everything that needs no board: firmware unit tests (native gcc), link library,
                             # agent, desktop app, demo sites, security checks, end-to-end on a simulated device
host/e2e/regress.sh --fuzz   # + a short fuzz run of the link parser
firmware/tests/host/run.sh   # firmware unit tests only
```

With a board attached: `python3 host/e2e/run.py --backend board` runs the end-to-end cases on the real device
(it presses the buttons through the console; set the device clock first), and `host/e2e/hw_checks.py usb|msc|lockcycle|gate|secure|put|…` checks
USB, the drive, locking and pairing (`gate` needs the desktop app's daemon running). All of it in one go, with a
PASS / FAIL table at the end:

```bash
IV_LOCK_OWNER=<name> IV_PIN=<debug PIN> PI_HOST=local python3 host/e2e/hil.py [--quick] [--demo] [--report hil.md]
```

`hil.py` flashes the development build (`GAMES=ON`), sets the clock, unlocks with `IV_PIN`, then runs the board
end-to-end cases and every hardware check; `--demo` also flashes the `DEMO=1` release build, runs its checklist and
flashes the development build back. It never touches option bytes. The smart-card tests need
`libssl-dev`; `firmware/tools/ccid_check.sh` checks the card with OpenSC and SSH. Measured results:
[TEST_RESULTS.md](TEST_RESULTS.md). CI (`.github/workflows/ci.yml`) runs the host tests, a short fuzz run and
the five firmware builds on every push.

## Release packages

```bash
release/firmware.sh   # release/dist/inkvault-firmware-<version>.tar.gz: DEMO=1 and development builds
release/build.sh      # release/dist/inkvault-host-<version>.tar.gz: the desktop app
```

Both take the version from the sources (`firmware/inkvault_cmake/app/version.h`, `host/inkvault_app/__init__.py`),
warn when the working tree has uncommitted changes and refuse to package a file that holds a home path.
`firmware.sh` builds with `GAMES=ON` (`release/` with `DEMO=1` as well), refuses compiler warnings, strips the
debug information from the `.elf` files and writes `SHA256SUMS` and `FLASHING.txt` (ST-LINK with
STM32_Programmer_CLI or ST's OpenOCD).

To flash or test the files of a package exactly as published, without building:

```bash
FLASH_ELF=release/inkvault-<version>.elf firmware/tools/build_flash.sh flash
python3 host/e2e/hil.py --demo --elf dev/inkvault-<version>.elf --demo-elf release/inkvault-<version>.elf
```

(`hil.py` needs `IV_LOCK_OWNER`, `IV_PIN` and the board on the host, see `host/e2e/hil.py --help`.)
