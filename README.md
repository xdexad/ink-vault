<p align="center">
  <img src="media/inkvault-title.svg" width="100%" alt="InkVault">
</p>

![InkVault booting on the NUCLEO-C5A3ZG](media/photos/2026-11-25_banner-boot.jpg)

**An offline password vault and 2FA keychain with an e-paper screen.**
Built on the STM32C5 microcontroller (NUCLEO-C5A3ZG board). No phone, no cloud, no app needed —
and an optional desktop app with a local AI that fills in logins and forms for you, while the
secrets stay on the device.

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

- 🔑 **Stores passwords**, 2FA (TOTP) secrets, notes, identities and payment cards (never a CVV),
  encrypted in the chip's flash. Expiry warnings for VPN, SSH and card entries.
- ⌨️ **Types a password** into any computer as a USB keyboard, after you confirm with a button.
  Manual mode needs no software at all: pick an entry, press TYPE.
- ⏱️ **Shows 2FA codes** from its own real-time clock.
- 🎲 **Generates passwords** and passphrases with the hardware random number generator.
- 🧭 **Fills logins and forms** with the desktop app: one hotkey, check the site on the e-paper,
  hold B4, and the device types. Look-alike sites are refused on the device.
- 🪪 **Smart card for SSH**: a USB smart-card reader with a P-256 key made on the device
  (build option `CCID=ON`); every signature waits for a button hold.
- 🖥️ **Desktop app and CLI** add and edit entries from a computer; every change is confirmed on the device.
- 💾 **Encrypted backups**, locked with six words the device makes and shows only on its own screen.
  Restore on any InkVault ([format](firmware/BACKUP_FORMAT.md)).
- 🔒 **Unlocks with a 6-symbol PIN** on a shuffled grid. Three wrong PINs erase the vault.
  Locks when idle, when USB goes away, or by hand.
- 📜 **Fill history** on the device (64 records, never a secret), site QR code for the phone.
- 💤 **Sleeps** when idle. The e-paper keeps the picture without power.
- 🦊 Optional **geek mode** with Vix the fox, animated on the e-paper.

## On the computer: local AI autofill (optional)

The desktop app `inkvaultd` (Linux) adds one-hotkey filling on top of the device:

1. Press `Ctrl+Alt+P` on a login page, a form or a checkout.
2. The local agent reads the window: the accessibility tree first, OCR if there is none.
3. It sends the device a **fill plan**: site, page kind, field types. The plan has no field for a value.
4. The device checks the site against its own rules and shows the site and the entry on the e-paper.
5. Hold B4 to allow (B1 or 60 s without a press: nothing is typed). The device types the values itself.

The local AI makes new sites work without per-site rules: rules come first, then a small language
model running offline on the CPU (llama.cpp, optional) labels the fields the rules could not, and may
only answer from fixed lists (field types, page kinds). A small field classifier of our own raised
the accuracy on unseen field wording from 70.6 % to 79.9 % at 0.28 ms per field. The AI only ever
learns which fields to fill, never a stored password, and its phishing hint can only make the device
stricter. Multi-step sign-ins, address forms, payment pages and `app:` bindings for SSH/VPN prompts are
supported; CAPTCHA, push approvals, 3-D Secure and system password prompts are left to you.

Install, demo sites and the threat model: [docs/INSTALL.md](docs/INSTALL.md),
[docs/DEMO.md](docs/DEMO.md), [docs/SECURITY.md](docs/SECURITY.md). No hardware at hand:
`cd host && python3 -m inkvault_app daemon --mock --open` runs the app against a simulated device.

## Why it is safe

- The vault key is locked inside the chip's crypto engine (SAES with the device-unique key).
  Software can use it but never read it. A copy of the flash is useless on another chip.
- The device works offline. Nothing leaves it until you press a button.
- Secrets are wiped from the screen and memory when the vault locks.
- The computer never receives a stored password, 2FA seed or card number: no link command returns one,
  and the device itself decides where a login may be typed (exact host, look-alikes blocked).
- Optional encrypted, paired link to the app (`SECURE=ON`): ECDH P-256, a six-digit code compared on the
  e-paper, AES-256-GCM.
- What it does **not** protect against (a compromised computer sees the typed keystrokes, a development
  board has no readout protection): [docs/SECURITY.md](docs/SECURITY.md).

## Hardware

<table>
<tr>
<td valign="top">

| Part | Notes |
|---|---|
| NUCLEO-C5A3ZG | STM32C5A3ZG, Cortex-M33<br>144 MHz, 1 MB flash |
| WeAct 2.9" e-paper | 296 × 128, black / white / red<br>SSD1680, SPI |
| 4 push buttons | B1–B4 next to the screen |

Wiring, pin mapping and display notes: [docs/HARDWARE.md](docs/HARDWARE.md).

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
| [docs/HARDWARE.md](docs/HARDWARE.md) | Board, pin mapping, buttons, e-paper display |
| [firmware/VAULT_DESIGN.md](firmware/VAULT_DESIGN.md) | How the vault is encrypted and stored |
| [firmware/LINK_PROTOCOL.md](firmware/LINK_PROTOCOL.md) | USB link to the computer (protocol v4) |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, guarantees and limits |
| [docs/INSTALL.md](docs/INSTALL.md) · [docs/DEMO.md](docs/DEMO.md) | Desktop app install, demo walkthrough |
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
- QR Code generator library by Project Nayuki: MIT
  (`firmware/inkvault_cmake/app/third_party/qrcodegen/`)
- Optional local AI runtime, downloaded by `host/tools/ai_setup.sh`, not part of this repository:
  llama.cpp (MIT), Qwen3-1.7B / Qwen3-0.6B and SmolVLM-500M-Instruct models (Apache-2.0)
