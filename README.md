InkVault
========

An offline password vault and TOTP keychain with an e-paper display, built on the
STM32C5 microcontroller (NUCLEO-C5A3ZG).

InkVault stores passwords, two-factor (TOTP) secrets, SSH keys, certificates and
encrypted notes. It shows the selected entry on the e-paper screen, types passwords
into the computer as a USB keyboard and computes TOTP codes from its own real-time
clock. No phone, cloud account or host software is needed.

The vault key is wrapped by the STM32C5 SAES engine with the device-unique hardware
key (DHUK), so it can be used but never read by software, and the vault cannot be
decrypted on another chip.

![Test firmware on the NUCLEO-C5A3ZG](media/photos/2026-11-22_test-fw-v0.2.jpg)

This is an entry for the STM32Cube Innovation Challenge by Elektor and
STMicroelectronics. Project page on Elektor Labs:
https://www.elektormagazine.com/labs/inkvault-offline-e-paper-password-vault-and-totp-keychain-on-stm32c5

Status
------

Early development. Working on the board: clock tree, UART console, four debounced
buttons, e-paper driver with full three-colour refresh (about 21 s) and fast
black/white partial refresh (about 0.8 s). Everything else is planned.

Planned:

- encrypted vault in internal flash, key wrapped with SAES + DHUK
- unlock with a 6-symbol PIN entered on a shuffled grid with four buttons,
  vault erased after 3 wrong attempts
- password typing as a USB HID keyboard (US layout), after button confirmation
- TOTP / HOTP (RFC 6238 / RFC 4226) on the HASH peripheral
- password and passphrase generator on the hardware TRNG
- read-only USB drive for VPN profiles and certificates while unlocked
- portable encrypted backup, companion tool over USB
- MPU isolation, tamper detection, low-power standby with RTC
- stretch goal: FIDO2 / U2F with the PKA and CCB

Hardware
--------

- NUCLEO-C5A3ZG (STM32C5A3ZG, Cortex-M33, 144 MHz, 1 MB flash, 256 KB RAM)
- WeAct Studio 2.9" e-paper, 296 x 128, black/white/red, SSD1680, SPI
- four push buttons next to the lower half of the screen

Connect the display before powering the board. Hot-plugging the display trips the
over-current protection of the Nucleo.

Building and flashing
---------------------

Requirements: arm-none-eabi-gcc, CMake, Ninja, STM32CubeProgrammer CLI.
The hardware configuration is made with STM32CubeMX2 (firmware/inkvault.ioc2),
the drivers are STM32 HAL2.

    firmware/tools/build_flash.sh            # build only
    firmware/tools/build_flash.sh flash      # build, flash, verify, reset

The firmware has a console on the ST-LINK virtual COM port (115200 8N1):

    python3 firmware/tools/uart.py cmd "help"

The flash script never writes option bytes. Readout protection (RDP) for a
finished device is a manual step and is never enabled during development.

Repository layout
-----------------

    firmware/        STM32CubeMX2 project, application code in inkvault_cmake/app/
    firmware/tools/  build/flash script, UART console helper, font generator
    media/           photos and material for publications
    datasheets/      index of the vendor documents used (the PDFs are not included)

License
-------

MIT, see LICENSE.

Third-party code keeps its own license: STM32 HAL2 drivers and device files
(BSD-3-Clause, STMicroelectronics, see the LICENSE.md files in
firmware/inkvault_cmake/), bitmap fonts generated from DejaVu Sans Mono (DejaVu
fonts license), Terminus Font (SIL OFL 1.1), partial-refresh waveform from the
WeAct Studio e-paper examples, EFF Large Wordlist for passphrases (Electronic
Frontier Foundation, CC BY 3.0 US; firmware/tools/data/README.md).
