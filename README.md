![InkVault booting on the NUCLEO-C5A3ZG](media/photos/2026-11-25_banner-boot.jpg)

# InkVault

**An offline password vault and 2FA keychain with an e-paper screen.**
Built on the STM32C5 microcontroller (NUCLEO-C5A3ZG board). No phone, no cloud, no app needed.

Unlock with the shuffled Grid PIN, 2FA codes, password generator (real screen captures):

<p>
  <img src="media/screens/2026-11-25_unlock.gif" width="200" alt="Unlock with the Grid PIN">
  <img src="media/screens/2026-11-25_totp.gif" width="200" alt="TOTP codes">
  <img src="media/screens/2026-11-25_generator.gif" width="200" alt="Password generator">
</p>

Geek mode with Vix the fox: dozing on the lock screen, wagging on About, angry before the last
PIN try, a ghost after the vault is erased:

<p>
  <img src="media/screens/2026-11-25_vix-doze.gif" width="150" alt="Lock screen: Vix dozing">
  <img src="media/screens/2026-11-25_vix-about.gif" width="150" alt="About screen: Vix wagging">
  <img src="media/screens/2026-11-25_vix-angry.gif" width="150" alt="Wrong PIN: Vix angry">
  <img src="media/screens/2026-11-25_vix-ghost.gif" width="150" alt="Vault erased: Vix's ghost">
</p>

## What it does

- 🔑 **Stores passwords**, 2FA (TOTP) secrets and notes, encrypted in the chip's flash.
- ⌨️ **Types a password** into any computer as a USB keyboard, after you confirm with a button.
- ⏱️ **Shows 2FA codes** from its own real-time clock.
- 🎲 **Generates passwords** and passphrases with the hardware random number generator.
- 🔒 **Unlocks with a 6-symbol PIN** on a shuffled grid. Three wrong PINs erase the vault.
- 💤 **Sleeps** when idle. The e-paper keeps the picture without power.
- 🦊 Optional **geek mode** with Vix the fox, animated on the e-paper.

## Why it is safe

- The vault key is locked inside the chip's crypto engine (SAES with the device-unique key).
  Software can use it but never read it. A copy of the flash is useless on another chip.
- The device works offline. Nothing leaves it until you press a button.
- Secrets are wiped from the screen and memory when the vault locks.

## Hardware

<img src="media/photos/2026-11-25_boot-front.jpg" width="280" align="right" alt="InkVault boot self-test on the NUCLEO-C5A3ZG">

| Part | Notes |
|---|---|
| NUCLEO-C5A3ZG | STM32C5A3ZG, Cortex-M33, 144 MHz, 1 MB flash |
| WeAct 2.9" e-paper | 296 × 128, black / white / red, SSD1680, SPI |
| 4 push buttons | B1–B4 next to the screen |

Connect the display **before** powering the board.

<br clear="all">

## Build and flash

You need `arm-none-eabi-gcc`, CMake, Ninja and STM32CubeProgrammer.

```sh
firmware/tools/build_flash.sh          # build
firmware/tools/build_flash.sh flash    # build, flash, reset
```

The firmware has a test console on the ST-LINK serial port (115200 baud):

```sh
python3 firmware/tools/uart.py cmd "help"
```

The scripts never touch option bytes or readout protection.

## Status

Work in progress for the **STM32Cube Innovation Challenge** (Elektor + STMicroelectronics).
Firmware 0.10: vault, PIN, TOTP, typing, generator, settings, sleep and Vix animations work on the board.
Next: companion app, backups, USB drive with files, power measurements, enclosure.

[Project page on Elektor Labs](https://www.elektormagazine.com/labs/inkvault-offline-e-paper-password-vault-and-totp-keychain-on-stm32c5)

## More

| File | What's inside |
|---|---|
| [firmware/VAULT_DESIGN.md](firmware/VAULT_DESIGN.md) | How the vault is encrypted and stored |
| [st-errata.md](st-errata.md) | ST quirks found along the way |

## License

MIT, see [LICENSE](LICENSE).

Third-party parts keep their licenses:
- STM32 HAL2 drivers and device files: BSD-3-Clause, STMicroelectronics
- Terminus Font: SIL OFL 1.1
- Bitmap fonts from DejaVu Sans Mono: DejaVu fonts license
- Partial-refresh waveform: WeAct Studio e-paper examples
- EFF Large Wordlist: Electronic Frontier Foundation, CC BY 3.0 US
  ([details](firmware/tools/data/README.md))
