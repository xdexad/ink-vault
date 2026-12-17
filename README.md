<p align="center">
  <img src="media/inkvault-title.svg" width="100%" alt="InkVault">
</p>

![InkVault booting on the NUCLEO-C5A3ZG](media/photos/2026-11-25_banner-boot.jpg)

**An offline password vault and 2FA keychain with an e-paper screen.**
It works on its own, with no phone, cloud or app. An optional desktop app with a local AI fills in logins and
forms for you, but the secrets never leave the device: it types them itself, as a USB keyboard, after you
confirm on its own screen.

<p>
  <img alt="MCU: STM32C5A3" src="https://img.shields.io/badge/MCU-STM32C5A3-03234B?style=flat-square">
  <img alt="Screen: e-paper B/W/R" src="https://img.shields.io/badge/screen-e--paper%20B%2FW%2FR-c0392b?style=flat-square">
  <img alt="Firmware: 1.8" src="https://img.shields.io/badge/firmware-1.8-555?style=flat-square">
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

🦊 **Geek mode** with Vix, the InkVault fox, animated on the e-paper ↓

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

- 🔑 **Stores** up to 446 passwords, 2FA (TOTP) secrets, notes, identities and payment cards (never a CVV),
  encrypted in the chip's flash. Warns before VPN, SSH and card entries expire. A password or note is shown only
  while a button is held, then wiped from the screen.
- 🔏 **Shows its own fingerprint** on the lock screen, so you can tell your device from a look-alike, and proves
  it to a paired computer with a signature only this chip can make ([below](#is-it-really-your-device)).
- ⌨️ **Types** a password into any computer as a USB keyboard: pick an entry, press TYPE, click into the
  field; typing starts three seconds later.
- ⏱️ **Shows 2FA codes** from its own real-time clock.
- 🎲 **Generates** passwords and passphrases with the hardware random number generator.
- 🔒 **Unlocks** with a 6-symbol PIN on a shuffled grid. Three wrong PINs erase the vault. An optional
  **duress PIN**, typed instead of the PIN, erases it on purpose and opens an empty one. Locks when idle, when USB
  is unplugged, or by hand.
- 🕰️ **Knows how old each password is** and lists weak, reused and over-a-year-old passwords; the comparison
  stays in the privileged part of the firmware, the screen shows titles only.
- 📌 **Finds entries fast**: pinned favourites on top, the list A-Z or as added, a jump to the next letter, and a
  dark theme.
- 💾 **Encrypted backups**, opened with six words that the device makes and shows only on its own screen.
  A backup restores on any InkVault, replacing everything or adding only what is missing.
- 🗝️ **Signs in with passkeys** as a FIDO2 security key (build option): Firefox, Chrome and other WebAuthn
  clients find it by themselves. Each sign-in waits for a button hold with the site's name on the screen; the keys
  are derived inside the chip and never leave it.
- 🍅 **A focus timer**: rounds of work with short breaks and a long one at the end; the lock screen shows it
  while it runs.
- 🎮 **Five small games** for the break, made for its four buttons.
- 💤 **Saves power**: it sleeps between events, drops into Stop mode on a power bank with nothing to do (still
  unlocked, awake again at a button press), and sleeps fully when idle. The e-paper keeps its picture without
  power.

**With a computer** (Linux desktop app, all local):

- 🧭 **Fills logins, 2FA, address forms and card details** with one hotkey. The device checks the site
  itself and refuses look-alike hosts.
- 🖥️ **Manages entries** from the app or a command line. Every change is confirmed on the device.
- 📥 **Imports passwords** from the CSV export of a browser (Chrome, Edge, Firefox, Safari) or a password manager
  (Bitwarden, KeePassXC, 1Password, Proton Pass, Dashlane, LastPass) with one confirmation on the device for up
  to 250 new entries.
- 🪪 **Acts as a smart card** (build option): three keys made on the device, P-256 or P-384, for SSH and
  sign-in, signatures and decryption, with a PIN and a PUK. Every operation waits for a button hold.
- 📁 **Carries files**: a VPN profile or a config file stored in the vault appears on the device's small USB
  drive while it is unlocked and you allow it; a file copied onto the drive can be kept in the vault with one hold.
- 🔐 **Encrypted, paired link** to the app: a six-digit code is compared on the e-paper once per computer;
  after that the computer reopens the encrypted link by itself after every unlock, and first checks that it is
  talking to the same chip.
- 📜 **Fill history** on the device (64 records, never a secret), and a QR code of a site's address for
  your phone.
- 📊 **Status page** on the idle screen, if you allow it: the computer's CPU and memory, a build's result, the
  next calendar event, unread mail, or gauges from your own script. Off by default; switching it on is a hold of
  the button, because it lets the computer write on the screen.
- ⬆️ **Signed firmware, updated over its own USB.** The device's own bootloader:
  - checks the firmware's ECDSA signature at every start;
  - over USB, takes only files signed with the release key, checking them before it erases anything;
  - takes no older version than the one installed.

  An update that is cut off leaves the device in update mode until a good file arrives (B1 + B4 at power-up
  also starts it), so an update cannot brick the device. The vault stays
  ([details](firmware/UPDATE_FORMAT.md)).

## Is it really your device?

<table>
<tr>
<td valign="top">

A password vault is worth stealing, and a vault you type your PIN into is worth swapping for a look-alike.
So InkVault shows a **fingerprint** on its lock screen: a small mirrored 5 × 5 picture and a code such as
`fp J7W3-W2TN`.

It is computed inside the privileged kernel from the chip's **hardware unique key**, a key that the crypto
engine can use but no software and no debugger can read. Only five public bytes come out. Another board, even one
running the same firmware, gets a different code (and almost surely a different picture), and nobody can make
a board compute yours.

Write the code down once (the About screen shows it too). Before you type the PIN, glance at the picture:
a different one means a different device.

A picture can be copied, so a paired computer checks more. From the same hardware key the kernel derives a
signing key, and at every connect, before the PIN, it signs a fresh random challenge from the computer; a
look-alike cannot answer. The desktop app then names the fingerprint code the lock screen must show, so you
compare it with what you see before you type the PIN.

</td>
<td valign="top" align="center" width="160">
<img src="media/screens/2026-12-12_lock-fingerprint.png" width="128" alt="Lock screen with the device fingerprint: a 5 by 5 picture and the code fp J7W3-W2TN"><br>
<sub>the lock screen:<br>is it yours?</sub>
</td>
</tr>
</table>

## How a fill works

<p align="center"><img src="media/screens/2026-12-13_fill.gif" width="200" alt="A fill on the device: the request, a hold of B4 on ALLOW, the fields typed, fill ended"><br>
<sub>a real fill, captured from the device: the request, a hold of B4, the device types, the fill ends</sub></p>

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

## Your passwords under control

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-12_password-age.png" width="128" alt="Entry screen: the password line says 14 mo ago"></td>
<td align="center"><img src="media/screens/2026-12-12_old-passwords.png" width="128" alt="Password check: three weak passwords and one set over a year ago, marked with a tilde"></td>
<td align="center"><img src="media/screens/2026-12-11_password-check.png" width="128" alt="Password check: weak and reused passwords by title"></td>
<td align="center"><img src="media/screens/2026-12-11_import.png" width="128" alt="IMPORT? request: one question for many new entries"></td>
</tr>
<tr>
<td align="center"><sub>when the password<br>was set</sub></td>
<td align="center"><sub>old passwords<br>in the check</sub></td>
<td align="center"><sub>weak and reused,<br>compared inside the kernel</sub></td>
<td align="center"><sub>moving in from a browser:<br>one question</sub></td>
</tr>
</table>

The device stamps the date itself whenever a password changes; a computer can neither set nor remove it.

**Moving in and out.** Passwords come in from the CSV export of ten browsers and password managers, and the
SSH keys of `~/.ssh` come in as notes, all with one hold of the button. Going the other way, the device's
encrypted backup is opened on a computer with the six backup words and turns into a CSV for any browser,
Bitwarden or KeePassXC, a printable text, the key files again, byte for byte, or a page of QR codes that moves
the 2FA secrets to a phone. A backup can also be merged into a device: it adds what is missing and deletes
nothing. The desktop app keeps the device's settings next to every backup it makes.

## Made for everyday use

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-11_pinned.png" width="128" alt="Entry list with two pinned entries at the top, marked by a folded corner"></td>
<td align="center"><img src="media/screens/2026-12-11_dark-theme.png" width="128" alt="Entry list in the dark theme: white on black"></td>
<td align="center"><img src="media/screens/2026-12-11_about-storage.png" width="128" alt="About screen with the number of entries and how full the vault is"></td>
<td align="center"><img src="media/screens/2026-12-11_boot-thanks.png" width="128" alt="Boot screen: self-tests and thanks to STMicroelectronics and Elektor"></td>
<td align="center"><img src="media/screens/2026-12-12_update-mode.png" width="128" alt="UPDATE MODE screen: ready for new firmware over USB, vault locked and kept, version and fingerprint"></td>
</tr>
<tr>
<td align="center"><sub>pinned entries on top<br>(hold BACK on an entry)</sub></td>
<td align="center"><sub>dark theme,<br>list A-Z or as added</sub></td>
<td align="center"><sub>how full<br>the vault is</sub></td>
<td align="center"><sub>crypto self-tests<br>at every start</sub></td>
<td align="center"><sub>firmware update over USB,<br>no programmer</sub></td>
</tr>
</table>

Notes (a Wi-Fi key, recovery codes, a door code) are shown while SHOW is held, turn their pages if they are
long, and are wiped from the screen when you let go, like a password.

## A short break

Five games for the four buttons, storing nothing: **stack** (falling blocks), **firewall** (a shooter),
**defrag** (a ball breaks fragmented blocks), **worm** (eats data packets, dodges firewall cells) and **packer**
(push equal data blocks together until they pack into 2M).

<table>
<tr>
<td align="center"><img src="media/screens/2026-12-11_firewall.png" width="128" alt="firewall: a cannon defends four firewall walls against marching malware"></td>
<td align="center"><img src="media/screens/2026-12-12_defrag.png" width="128" alt="defrag: three rows of fragmented blocks above the head and the ball"></td>
<td align="center"><img src="media/screens/2026-12-12_worm.png" width="128" alt="worm: the worm and a data packet to eat"></td>
<td align="center"><img src="media/screens/2026-12-12_packer.png" width="128" alt="packer: data blocks of 1K to 16K in a 4 by 4 grid"></td>
</tr>
<tr>
<td align="center"><sub>firewall</sub></td>
<td align="center"><sub>defrag</sub></td>
<td align="center"><sub>worm</sub></td>
<td align="center"><sub>packer</sub></td>
</tr>
</table>

## Vix, the InkVault fox

In geek mode a small fox lives on the screen and keeps an eye on the vault. On the idle screen she says what she
makes of it, the most urgent first: "all safe", "backup due", "check passwords", "weaker settings", "entry
expires". She never names an entry or counts passwords, and she forgets it all at the lock.

She also keeps the time of day and the season: asleep under the moon at night, coffee in the morning, tea in the
evening, a knitted hat and snow in winter. Now and then she peeks in from the screen's edges, works with a tomato
in the focus timer, gets cross when you poke her (and dizzy if you keep going), looks scared on the first unlock
after a tamper event, and lights her fox-fire when a backup is safe.

## The desktop app

Terminal style like the device, light and dark, the entry editor beside the list. It shows which passwords are
old and fills sites with one hotkey; it never sees a stored password.

<p align="center">
  <img src="media/screens/2026-12-12_desktop-app.jpg" width="720" alt="The desktop app's vault view in the dark theme: entry list with tags (password, 2FA, old) and the entry editor showing when the password was set">
</p>

## Why it is safe

- The vault key is locked inside the chip's crypto engine (SAES with the device-unique key). Software can
  use it but never read it. A copy of the flash is useless on another chip.
- The computer never receives a stored password, 2FA seed or card number: no link command returns one.
- The device decides where a secret may be typed, and nothing is typed without a button press on the
  device.
- **Approvals only by a real finger.** The privileged kernel watches the confirm button itself and locks its
  pins' configuration, so even a bug in the USB code cannot press it: deleting or changing an entry, pairing a
  computer, moving the clock, restoring a backup, signing with a passkey or a smart-card key or starting a
  firmware update goes through only after you hold the button on that request's screen.
- **The kernel has the last word on the screen.** The e-paper driver is part of the privileged kernel. While it
  waits for a hold it writes its own band over the top of the picture, with what the hold will really allow,
  so a confused or hostile screen cannot ask for one thing and approve another.
- Secrets are wiped from the screen and memory when the vault locks; a firmware crash erases all RAM in
  hardware before the chip restarts. The memory protection unit keeps code read-only and RAM
  non-executable, the USB stack, link protocol and user interface run unprivileged and reach the vault
  only through checked kernel calls, data from the computer is parsed in a sandbox that cannot reach the
  vault key, and the chip's tamper detection erases the vault key in hardware on a clock, calendar or
  crypto fault.
- What it does **not** protect against: a compromised computer sees the typed keystrokes, and a
  development board has no readout protection. Details in [docs/SECURITY.md](docs/SECURITY.md).

## At a glance

| | |
|---|---|
| Screen | 2.9" e-paper, 296 × 128, black / white / red; keeps the picture without power |
| Controls | four buttons beside the screen |
| Processor | STM32C5A3 (Arm Cortex-M33, 144 MHz) with hardware AES, SAES, HASH, PKA (P-256, P-384) and random number generator |
| Vault | up to 446 entries, AES-256-GCM per record, key wrapped by the chip's hardware unique key |
| Unlock | 6-symbol PIN on a shuffled grid; three wrong PINs erase the vault; optional duress PIN |
| 2FA | TOTP (RFC 6238; SHA-1, SHA-256, SHA-512) from the device's own clock |
| USB | keyboard, a small drive while unlocked, the link to the desktop app, optional smart-card reader and FIDO2 security key; firmware update after a confirmation on the device |
| Computer | Linux desktop app and command line, all local, no cloud |
| Tests | every release runs end-to-end and hardware checks on the board ([results](docs/TEST_RESULTS.md)) |

<p align="center">
<img src="media/photos/2026-11-25_front.jpg" width="360" alt="InkVault boot self-test on the NUCLEO-C5A3ZG">
</p>

## More

**Use it:** [user guide](docs/USER_GUIDE.md) · [desktop app install](docs/INSTALL.md) ·
[a four-minute demo, also without hardware](docs/DEMO.md) · [releases](https://github.com/xdexad/ink-vault/releases) ·
[what changed](CHANGELOG.md)

**How it works:** [security: guarantees and limits](docs/SECURITY.md) · [vault design](firmware/VAULT_DESIGN.md) ·
[USB link protocol](firmware/LINK_PROTOCOL.md) · [backup format](firmware/BACKUP_FORMAT.md) ·
[test results](docs/TEST_RESULTS.md)

**Build your own:** [hardware and wiring](docs/HARDWARE.md) · [build and flash](docs/BUILD.md) ·
[from development board to a final device](docs/HARDENING.md) · [ST quirks found along the way](st-errata.md)

Project page: [Elektor Labs](https://www.elektormagazine.com/labs/inkvault-offline-e-paper-password-vault-and-totp-keychain-on-stm32c5),
STM32Cube Innovation Challenge.

## License

MIT, see [LICENSE](LICENSE). Third-party parts (ST drivers, CMSIS, the Terminus font, the EFF wordlist,
the QR code library, the optional local AI runtime) keep their own licenses: [THIRD_PARTY.md](THIRD_PARTY.md).
