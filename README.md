<p align="center">
  <img src="media/inkvault-title.svg" width="100%" alt="InkVault">
</p>

![InkVault booting on the NUCLEO-C5A3ZG](media/photos/2026-11-25_banner-boot.jpg)

**An offline password vault and 2FA keychain with an e-paper screen.**
Built on the STM32C5 microcontroller (NUCLEO-C5A3ZG board). It works on its own, with no phone, cloud or app.
An optional desktop app with a local AI fills in logins and forms for you. The secrets stay on the device.

<p>
  <img alt="MCU: STM32C5A3" src="https://img.shields.io/badge/MCU-STM32C5A3-03234B?style=flat-square">
  <img alt="Core: Cortex-M33" src="https://img.shields.io/badge/core-Cortex--M33-03234B?style=flat-square">
  <img alt="Screen: e-paper B/W/R" src="https://img.shields.io/badge/screen-e--paper%20B%2FW%2FR-c0392b?style=flat-square">
  <img alt="Firmware: 1.1" src="https://img.shields.io/badge/firmware-1.1-555?style=flat-square">
  <img alt="Cloud: none" src="https://img.shields.io/badge/cloud-none-black?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-555?style=flat-square">
</p>

### ▶ Live from the e-paper

Real screen captures taken from the device's frame buffer. They are **animated GIFs**: give them a
second to load, then they loop. ↓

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

**On its own**, with no software on the computer:

- 🔑 **Stores** passwords, 2FA (TOTP) secrets, notes, identities and payment cards (never a CVV), encrypted in
  the chip's flash. Warns before VPN, SSH and card entries expire. A password or note is shown only while a
  button is held, then wiped from the screen.
- 📌 **Finds entries fast**: pinned favourites on top, the list A-Z or as added, a jump to the next letter, and a
  dark theme.
- ⌨️ **Types** a password into any computer as a USB keyboard: pick an entry, press TYPE, click into the
  field; typing starts three seconds later.
- ⏱️ **Shows 2FA codes** from its own real-time clock.
- 🎲 **Generates** passwords and passphrases with the hardware random number generator.
- 🔒 **Unlocks** with a 6-symbol PIN on a shuffled grid. Three wrong PINs erase the vault. Locks when idle,
  when USB is unplugged, or by hand.
- 💾 **Encrypted backups**, opened with six words that the device makes and shows only on its own screen.
  A backup restores on any InkVault ([format](firmware/BACKUP_FORMAT.md)).
- 🔏 **Shows its own fingerprint** on the lock screen, made from the chip's hardware unique key, so a swapped
  device is easier to spot.
- 💤 **Sleeps** when idle. The e-paper keeps its picture without power.

**With a computer** (Linux desktop app, all local):

- 🧭 **Fills logins, 2FA, address forms and card details** with one hotkey. The device checks the site
  itself and refuses look-alike hosts.
- 🖥️ **Manages entries** from the app or a CLI. Every change is confirmed on the device.
- 📥 **Imports passwords** from the CSV export of a browser (Chrome, Edge, Firefox, Safari) or a password manager
  (Bitwarden, KeePassXC, 1Password, Proton Pass, Dashlane, LastPass) with one
  confirmation on the device for up to 250 new entries ([how](docs/USER_GUIDE.md#10a-importing-passwords-from-a-browser-or-another-password-manager)).
- 🔍 **Finds weak, reused and old passwords** on the device itself: the comparison stays in the privileged part of
  the firmware, the screen shows titles only ([how](docs/USER_GUIDE.md#89a-password-check)).
- 🪪 **Acts as a smart card for SSH**: a USB smart-card reader with a P-256 key generated on the device
  (build option `CCID=ON`). Every signature waits for a button hold.
- 🔐 **Encrypted, paired link** to the app: a six-digit code is compared on the e-paper once per computer;
  after that the computer reopens the encrypted link by itself after every unlock.
- 📜 **Fill history** on the device (64 records, never a secret), and a QR code of a site's address for
  your phone.
- 📊 **Idle screen** with the computer's CPU and memory load while the app is connected.

## How a fill works

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-07_fill-login.png" width="128" alt="Fill request: site, entry, what will be typed"></td>
<td align="center"><img src="media/screens/2026-12-07_fill-form.png" width="128" alt="Address form from an identity profile"></td>
<td align="center"><img src="media/screens/2026-12-07_blocked.png" width="128" alt="Look-alike site blocked"></td>
<td align="center"><img src="media/screens/2026-12-07_history.png" width="128" alt="Fill history on the device"></td>
<td align="center"><img src="media/screens/2026-12-07_qr.png" width="128" alt="QR code of a site address"></td>
</tr>
<tr>
<td align="center"><sub>the device asks:<br>site, entry, fields</sub></td>
<td align="center"><sub>address forms from<br>an identity profile</sub></td>
<td align="center"><sub>look-alike site:<br>nothing is typed</sub></td>
<td align="center"><sub>fill history,<br>never a secret</sub></td>
<td align="center"><sub>site QR code<br>for the phone</sub></td>
</tr>
</table>

## 1.1: a device fingerprint and a fifth game

- 🔏 **Device fingerprint** on the lock screen and the about screen: a small picture and a code such as
  `fp J7W3-W2TN`, made inside the kernel from the chip's hardware unique key. Write it down once; a device that
  shows a different one is not yours.
- 🧩 **packer**, a fifth game: push data blocks around a 4 x 4 grid; two equal blocks pack into one twice the
  size, from 1K up to 2M.

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-12_lock-fingerprint.png" width="128" alt="Lock screen with the device fingerprint: a 5 by 5 picture and the code fp J7W3-W2TN"></td>
<td align="center"><img src="media/screens/2026-12-12_packer.png" width="128" alt="packer: data blocks of 1K to 16K in a 4 by 4 grid"></td>
</tr>
<tr>
<td align="center"><sub>device fingerprint:<br>is it yours?</sub></td>
<td align="center"><sub>packer</sub></td>
</tr>
</table>

## 1.0: password age, four games, the app in the device's look

- 🕰️ **Password age**: the device notes when each password was set and shows "3 d ago" on the entry screen; the
  password check now also lists passwords set over a year ago, next to reused and weak ones.
- 🎮 **Four games** for a break (build option `GAMES`): **stack** (falling blocks), **firewall** (a shooter),
  **defrag** (a ball breaks fragmented blocks) and **worm** (eats data packets, dodges firewall cells).
- 📄 **Long notes** turn their pages while SHOW is held.
- 🖥️ **The desktop app in the device's look**: terminal style, light and dark, the editor beside the list.

<p align="center">
  <img src="media/screens/2026-12-12_desktop-app.jpg" width="720" alt="The desktop app's vault view in the dark theme: entry list with tags (password, 2FA, old) and the entry editor showing when the password was set">
</p>

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-12_password-age.png" width="128" alt="Entry screen: the password line says 14 mo ago"></td>
<td align="center"><img src="media/screens/2026-12-12_old-passwords.png" width="128" alt="Password check: three weak passwords and one set over a year ago, marked with a tilde"></td>
<td align="center"><img src="media/screens/2026-12-12_defrag.png" width="128" alt="defrag: three rows of fragmented blocks above the head and the ball"></td>
<td align="center"><img src="media/screens/2026-12-12_worm.png" width="128" alt="worm: the worm and a data packet to eat"></td>
</tr>
<tr>
<td align="center"><sub>when the password<br>was set</sub></td>
<td align="center"><sub>old passwords<br>in the check</sub></td>
<td align="center"><sub>defrag</sub></td>
<td align="center"><sub>worm</sub></td>
</tr>
</table>

## Notes, pinned entries, dark theme and a game break (0.15)

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-11_pinned.png" width="128" alt="Entry list with two pinned entries at the top, marked by a folded corner"></td>
<td align="center"><img src="media/screens/2026-12-11_dark-theme.png" width="128" alt="Entry list in the dark theme: white on black"></td>
<td align="center"><img src="media/screens/2026-12-11_firewall.png" width="128" alt="firewall: a cannon defends four firewall walls against marching malware"></td>
<td align="center"><img src="media/screens/2026-12-11_about-storage.png" width="128" alt="About screen with the number of entries and how full the vault is"></td>
</tr>
<tr>
<td align="center"><sub>pinned entries on top<br>(hold BACK on an entry)</sub></td>
<td align="center"><sub>dark theme,<br>list A-Z or as added</sub></td>
<td align="center"><sub>firewall: a shooter<br>(build option GAMES)</sub></td>
<td align="center"><sub>how full<br>the vault is</sub></td>
</tr>
</table>

## Moving in and checking passwords (0.14)

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-11_import.png" width="128" alt="IMPORT? request: one question for many new entries"></td>
<td align="center"><img src="media/screens/2026-12-11_password-check.png" width="128" alt="Password check: weak and reused passwords by title"></td>
<td align="center"><img src="media/screens/2026-12-11_boot-thanks.png" width="128" alt="Boot screen: self-tests and thanks to STMicroelectronics and Elektor"></td>
</tr>
<tr>
<td align="center"><sub>a browser's CSV export:<br>one question, additions only</sub></td>
<td align="center"><sub>weak and reused passwords,<br>compared inside the kernel</sub></td>
<td align="center"><sub>boot self-tests,<br>with thanks</sub></td>
</tr>
</table>

```mermaid
sequenceDiagram
    actor You
    participant App as Desktop app + local AI
    participant Dev as InkVault
    participant Site as Login page
    You->>App: Ctrl+Alt+P
    App->>App: read the window (accessibility tree, OCR as fallback)<br/>label the fields
    App->>Dev: fill plan: site, page kind, field types (no values)
    Dev->>Dev: match the site to an entry<br/>(exact host, look-alikes blocked)
    Dev->>You: e-paper shows the site and the entry
    You->>Dev: hold B4 (B1 or 60 s: nothing is typed)
    Dev->>Site: types the values as a USB keyboard
```

The local AI makes new sites work without per-site rules. Rules come first. A small field classifier of
our own handles unusual field wording: on unseen synthetic fields it raised accuracy from 70.6 % to
79.9 %, at 0.28 ms per field. An optional language model (llama.cpp, offline, on the CPU) labels what is
left, and may only answer from fixed lists. The AI only learns *which* fields to fill, never a stored
value, and its phishing hint can only make the device stricter.

Multi-step sign-ins, address forms, payment pages and `app:` entries for SSH/VPN prompts are supported.
CAPTCHAs, push approvals, 3-D Secure and system password prompts are left to you.

## Why it is safe

- The vault key is locked inside the chip's crypto engine (SAES with the device-unique key). Software can
  use it but never read it. A copy of the flash is useless on another chip.
- The computer never receives a stored password, 2FA seed or card number: no link command returns one.
- The device decides where a secret may be typed, and nothing is typed without a button press on the
  device.
- Secrets are wiped from the screen and memory when the vault locks; a firmware crash erases all RAM in
  hardware before the chip restarts. The memory protection unit keeps code read-only and RAM
  non-executable, the USB stack, link protocol and user interface run unprivileged and reach the vault
  only through checked kernel calls, data from the computer is parsed in a sandbox that cannot reach the
  vault key, and the chip's tamper detection erases the vault key in hardware on a clock, calendar or
  crypto fault.
- What it does **not** protect against: a compromised computer sees the typed keystrokes, and a
  development board has no readout protection. Details in [docs/SECURITY.md](docs/SECURITY.md).

## Try it

**No hardware:** the app and about two dozen fictional demo sites run against a simulated device.

```bash
python3 demo/server.py                                     # demo sites on http://<site>.localhost:8800
(cd host && python3 -m inkvault_app daemon --mock --open)  # second terminal: the app, simulated device
```

**With a board:** wire it as in [docs/HARDWARE.md](docs/HARDWARE.md), then

```bash
firmware/tools/build_flash.sh flash     # needs arm-none-eabi-gcc, CMake ≥ 3.30, ST-LINK
```

Build options, first start and tests: [docs/BUILD.md](docs/BUILD.md). Desktop app:
[docs/INSTALL.md](docs/INSTALL.md). A four-minute demo walkthrough: [docs/DEMO.md](docs/DEMO.md).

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

## Repository

| Path | What is in it |
|---|---|
| [`firmware/`](firmware/) | STM32C5 firmware (`inkvault_cmake/app/`), console and link tools, unit and fuzz tests |
| [`host/`](host/) | Desktop app `inkvaultd`, local agent, link library, end-to-end and security tests |
| [`demo/`](demo/) | Fictional sign-in, form and checkout sites for demos and tests |
| [`release/`](release/) | Packaging and the no-sudo installer for the desktop app |
| [`docs/`](docs/) | Build, install, demo, hardware and security documents |
| [`media/`](media/) | Photos and e-paper captures |
| [`CHANGELOG.md`](CHANGELOG.md) | What changed in each version |

## Documentation

| Document | What's inside |
|---|---|
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | Using the device: PIN, buttons, screens, settings, LEDs, troubleshooting |
| [docs/BUILD.md](docs/BUILD.md) | Toolchain, build options, flashing, first start, tests |
| [docs/HARDWARE.md](docs/HARDWARE.md) | Board, pin mapping, buttons, e-paper display |
| [docs/INSTALL.md](docs/INSTALL.md) · [docs/DEMO.md](docs/DEMO.md) | Desktop app install, demo walkthrough |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, guarantees and limits |
| [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) | Test suites, known-answer vectors, speed, clock and protection tests measured on the board |
| [docs/HARDENING.md](docs/HARDENING.md) | From development board to a final device: readout protection, boot, tamper, power |
| [firmware/VAULT_DESIGN.md](firmware/VAULT_DESIGN.md) | How the vault is encrypted and stored |
| [firmware/LINK_PROTOCOL.md](firmware/LINK_PROTOCOL.md) | USB link to the computer (protocol v5) |
| [firmware/BACKUP_FORMAT.md](firmware/BACKUP_FORMAT.md) | Encrypted backup file and restore |
| [st-errata.md](st-errata.md) | ST silicon and tool quirks found along the way |
| [Elektor Labs](https://www.elektormagazine.com/labs/inkvault-offline-e-paper-password-vault-and-totp-keychain-on-stm32c5) | Project page for the STM32Cube Innovation Challenge |

## License

MIT, see [LICENSE](LICENSE). Third-party parts (ST drivers, CMSIS, the Terminus font, the EFF wordlist,
the QR code library, the optional local AI runtime) keep their own licenses: [THIRD_PARTY.md](THIRD_PARTY.md).
