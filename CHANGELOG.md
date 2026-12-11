# Changelog

## Unreleased

### New

- **List order setting** (settings → list order, console `ui order az|added`): the entry list A-Z by title
  (case ignored; equal titles in the order they were added) instead of the order the entries were added. The
  selection stays on its entry when the order changes. Stored in the free bit 7 of the second settings byte,
  so a vault made with 0.14 opens with the order it had. The settings screen now scrolls (13 rows).
- **Dark theme** (settings → theme, console `ui theme light|dark`): every screen white on black; red stays red.
  The black/white plane is inverted on its way to the panel, so every screen gets it. Stored in the state
  record's spare byte (0 in older records: light).
- **Desktop app**: device settings show and change the list order and the theme (link SETTINGS_GET / SET fields
  10 and 11; each change still asks "CHANGE SETTING?" on the device). Hardware check `hw_checks.py settings`.
- **Letter jump**: holding MENU (B3) on the entry list jumps to the next initial letter. Console `ui list` prints
  the list in its on-screen order.
- **firewall**, a second game (`GAMES=ON`): a cannon at the bottom fires at malware marching down in rows, behind
  four firewall walls. Logic host-tested (a scripted player clears the first wave in every one of 200 games);
  console `firewall [start|state|quit]`. Both games share one screen through a small dispatcher.
- Hardware checks `hw_checks.py games` (moves, fire, steps, pause, quit, lock) and `order` (A-Z, selection,
  letter jump) on the board.

## 0.14.0 — 2026-12-11

Firmware and desktop app 0.14.0. A vault made with 0.13 opens unchanged; paired computers stay paired.

### New

- **Password import.** CSV exports of Chrome / Edge / Brave, Firefox, Safari, Bitwarden, KeePassXC, 1Password,
  Proton Pass, Dashlane and LastPass are imported from the desktop app (Vault → Import CSV) or the command
  line (`python3 -m inkvault_agent.link import-csv FILE.csv`). The device asks once, "IMPORT?", for up to
  250 new entries; changes and deletions are still confirmed one by one. Entries already on the device are
  skipped, TOTP secrets (otpauth links or base32) come along, and the device logs one "import" record. The demo vault
  loader uses the same single confirmation. Link command `IMPORT` (0x19), see `firmware/LINK_PROTOCOL.md`.
- **Password check** (menu → password check, console `vault check`): entries that share a password, grouped,
  and weak passwords (under 8 characters, one character type, well known, or containing the user name). The
  passwords are compared in the privileged kernel (a keyed tag per password, then an exact comparison); the
  screen gets entry numbers and flags only.
- **The entry list shows every entry** the vault holds (446; was the first 128), so large imports stay visible;
  holding B1 / B2 moves a page at a time after two seconds.
- **Privilege split.** The main loop (UI, display, USB stack, link protocol, console) runs unprivileged. The
  vault, crypto engines, flash, keys, clock, tamper and power handling form a small privileged kernel that
  the application reaches only through 152 numbered, pointer-checked kernel calls (`app/kapi.h`); a build
  step rejects any other use of kernel code. All 8 MPU regions are used; the USB interrupt is handled in the
  loop. `mpu` shows the regions, `mpu calls` the most frequent kernel calls, `mpu test …` the faults.
- **Sandboxed parsers.** Link frames, entry changes (PUT) and smart-card command data are parsed in a 4 KB
  unprivileged arena that is the only RAM they can reach; the privileged side checks every result again.
- **Tamper detection** (TAMP): a failing crystal clock, an RTC overflow or a crypto engine fault erases the
  vault key and the RAM that holds secrets in hardware. **Supply monitor** (PVD): the vault locks when the
  supply drops.
- **Fault trap**: any crash wipes all RAM, keeps a short record for the next boot (`fault`) and resets.
- **Paired computers resume** the encrypted link after every unlock without a new code (link v5); the
  computers are listed and forgotten on the device (menu → computers).
- **Restore is one transaction**: a restore cut by a power loss leaves the vault as it was.
- **RTC calibration** (`time cal`, `firmware/tools/rtc_cal.py`) and wake-up by the RTC (`sleep <s>`).
- **Boot screen** thanks STMicroelectronics and Elektor.

### Faster

- The entry list is built once per change (was after every log write): the slowest screen dropped from
  47 ms to 8 ms. A fill request reads each entry once: from 23 ms to 16 ms.
- The entry list decrypts each entry once (the 2FA mark no longer reads the entry a second time): 274 entries
  in 89 ms (was 183 ms).
- Polling of device state runs once per millisecond: about 8 times fewer kernel calls when idle.
- Drawing code built with `-O2`: the entry list draws in 3.9 ms (was 10.7 ms). Console output is interrupt
  driven.

### Fixed

- The lock on USB loss could fire on the next pass instead of after its grace period (a start time one
  millisecond in the future), so a short USB reset could lock the vault.
- Request titles wider than their frame (CHANGE SETTING?, UPDATE FIRMWARE?) ran over its edge; they now use
  the smaller font.

### Documentation

- User guide (`docs/USER_GUIDE.md`), notes for hardening a final device (`docs/HARDENING.md`), test results
  (`docs/TEST_RESULTS.md`), bill of materials and block diagram (`docs/HARDWARE.md`), build guide
  (`docs/BUILD.md`).

## 0.13.0 — 2026-12-07

Form filling with the desktop app and its local AI, smart card (PIV) for SSH, encrypted link (protocol v4),
identity profiles and payment cards.
