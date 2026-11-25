```text
  ██╗███╗   ██╗██╗  ██╗██╗   ██╗ █████╗ ██╗   ██╗██╗     ████████╗
  ██║████╗  ██║██║ ██╔╝██║   ██║██╔══██╗██║   ██║██║     ╚══██╔══╝
  ██║██╔██╗ ██║█████╔╝ ██║   ██║███████║██║   ██║██║        ██║
  ██║██║╚██╗██║██╔═██╗ ╚██╗ ██╔╝██╔══██║██║   ██║██║        ██║
  ██║██║ ╚████║██║  ██╗ ╚████╔╝ ██║  ██║╚██████╔╝███████╗   ██║
  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝  ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝

  offline password vault ░ 2FA keychain ░ e-paper ░ STM32C5
```

![InkVault booting on the NUCLEO-C5A3ZG](media/photos/2026-11-25_banner-boot.jpg)

**An offline password vault and 2FA keychain with an e-paper screen.**
Built on the STM32C5 microcontroller (NUCLEO-C5A3ZG board). No phone, no cloud, no app needed.

<p>
  <img alt="MCU: STM32C5A3" src="https://img.shields.io/badge/MCU-STM32C5A3-03234B?style=flat-square">
  <img alt="Core: Cortex-M33" src="https://img.shields.io/badge/core-Cortex--M33-03234B?style=flat-square">
  <img alt="Screen: e-paper B/W/R" src="https://img.shields.io/badge/screen-e--paper%20B%2FW%2FR-c0392b?style=flat-square">
  <img alt="Cloud: none" src="https://img.shields.io/badge/cloud-none-black?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-555?style=flat-square">
</p>

### ▶ Live from the e-paper

Real screen captures, taken from the device's frame buffer. They are **animated GIFs**: give them
a second to load, then they loop on their own. ↓

<table>
<tr>
<td align="center"><img src="media/screens/2026-11-25_unlock.gif" width="200" alt="Unlock with the Grid PIN"></td>
<td align="center"><img src="media/screens/2026-11-25_totp.gif" width="200" alt="TOTP codes"></td>
<td align="center"><img src="media/screens/2026-11-25_generator.gif" width="200" alt="Password generator"></td>
</tr>
<tr>
<td align="center">🔢 <b>Grid PIN unlock</b><br><sub>the symbols are shuffled every time</sub></td>
<td align="center">⏱️ <b>2FA codes</b><br><sub>big digits, live countdown</sub></td>
<td align="center">🎲 <b>Password generator</b><br><sub>hardware random numbers</sub></td>
</tr>
</table>

🦊 **Geek mode** with Vix the fox, animated on the e-paper ↓

<table>
<tr>
<td align="center"><img src="media/screens/2026-11-25_vix-doze.gif" width="150" alt="Lock screen: Vix dozing"></td>
<td align="center"><img src="media/screens/2026-11-25_vix-about.gif" width="150" alt="About screen: Vix wagging"></td>
<td align="center"><img src="media/screens/2026-11-25_vix-angry.gif" width="150" alt="Wrong PIN: Vix angry"></td>
<td align="center"><img src="media/screens/2026-11-25_vix-ghost.gif" width="150" alt="Vault erased: Vix's ghost"></td>
</tr>
<tr>
<td align="center"><sub>💤 dozing on the lock screen</sub></td>
<td align="center"><sub>👋 wagging on About</sub></td>
<td align="center"><sub>😠 angry before the last PIN try</sub></td>
<td align="center"><sub>👻 a ghost after the vault is erased</sub></td>
</tr>
</table>

## What it does

- 🔑 **Stores passwords**, 2FA (TOTP) secrets and notes, encrypted in the chip's flash.
- ⌨️ **Types a password** into any computer as a USB keyboard, after you confirm with a button.
- ⏱️ **Shows 2FA codes** from its own real-time clock.
- 🎲 **Generates passwords** and passphrases with the hardware random number generator.
- 🖥️ **Companion CLI** adds and edits entries from a computer; every change is confirmed on the device.
- 🔒 **Unlocks with a 6-symbol PIN** on a shuffled grid. Three wrong PINs erase the vault.
- 💤 **Sleeps** when idle. The e-paper keeps the picture without power.
- 🦊 Optional **geek mode** with Vix the fox, animated on the e-paper.

## Why it is safe

- The vault key is locked inside the chip's crypto engine (SAES with the device-unique key).
  Software can use it but never read it. A copy of the flash is useless on another chip.
- The device works offline. Nothing leaves it until you press a button.
- Secrets are wiped from the screen and memory when the vault locks.

## Hardware

<table>
<tr>
<td valign="top">

| Part | Notes |
|---|---|
| NUCLEO-C5A3ZG | STM32C5A3ZG, Cortex-M33<br>144 MHz, 1 MB flash |
| WeAct 2.9" e-paper | 296 × 128, black / white / red<br>SSD1680, SPI |
| 4 push buttons | B1–B4 next to the screen |

Connect the display **before** powering the board.

</td>
<td valign="top" align="right" width="320">
<img src="media/photos/2026-11-25_front.jpg" width="300" alt="InkVault boot self-test on the NUCLEO-C5A3ZG">
</td>
</tr>
</table>

## More

| Link | What's inside |
|---|---|
| [Elektor Labs](https://www.elektormagazine.com/labs/inkvault-offline-e-paper-password-vault-and-totp-keychain-on-stm32c5) | Project page for the STM32Cube Innovation Challenge |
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
