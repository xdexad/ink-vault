# Changelog

## 1.8.0 — 2026-12-17

Firmware and desktop app 1.8.0. A vault made with an earlier version opens unchanged; paired computers stay paired
and learn the device's fingerprint code at the next unlock. The link protocol is 10 (merge restore, fingerprint in
the device proof): update the firmware and the desktop app together. A device with 1.3.0 or later updates over USB
(`release/inkvault-1.8.0.ivfw`); the bootloader is the same as in 1.5.0. From 1.2.0 or earlier, flash the
`_full.hex` once with the ST-LINK.

### New

- **Smart card: three slots, P-384, PUK** (`CCID=ON`): keys in slots 9A (authentication), 9C (digital signature,
  PIN right before every signature) and 9D (key management: ECDH key agreement for decryption), each ECC P-256 or
  P-384 (a new PKA module next to the P-256 one), with their own self-signed certificates. PUK (default
  `12345678`): RESET RETRY COUNTER unblocks the PIN, CHANGE REFERENCE DATA changes the PIN or the PUK. Every
  operation is held with B4; the kernel's band names the operation and the slot, and the hold allows only that.
  Console: `ccid gen [9a|9c|9d] [p256|p384]`, `ccid pub [slot]`, `ccid status` (keys, PIN and PUK tries),
  `ccid selftest` (both curves). Older devices keep their 9A key and PIN.
- **Vix's mood** (geek theme): on the idle screen the fox shows what she makes of the vault's safety, the most
  urgent first, in her face and one line: "fill blocked!", wrong PINs typed before this unlock, "weaker settings"
  (a later or no auto-lock, the USB-loss lock off), "backup due", "check passwords" (reused or weak; the password
  check runs on the way to the idle screen), "entry expires", "old passwords"; otherwise "all safe". No entry names
  and no counts of passwords; the facts end at the lock. Console: `ui mood`.
- **Poke Vix**: POKE (B1) on the idle screen; a face and a word for each poke, crosser the more pokes in a row,
  then dizzy. Not activity: the auto-lock keeps counting. Console: `ui poke`.
- **Merge a backup** (link protocol 10): "Add new…" next to "Restore…" in the desktop app (`inkvault_link.py
  restore FILE --merge`) adds the backup's entries the device does not have in exactly that form and deletes
  nothing. The device asks "MERGE BACKUP?", and the kernel's band names the merge, so a hold for a merge never
  allows a replace. Entries are added one by one; repeating an interrupted merge adds only the rest.
- **Device settings with a backup**: the desktop app keeps the device settings (nothing secret) next to each
  backup it makes; "Settings…" puts them back, each change shown old → new on the device and held with B4.
- **The fingerprint code in the app's unlock gate**: the device adds its public fingerprint to the device proof
  answer when the app asks for it (link protocol 10; older apps get the answer they know); the computer stores it at the pairing (or at the next unlock of an older pairing),
  and the app's "Unlock InkVault on the device" card names the code the lock screen must show before the PIN.
- **2FA QR codes for a phone**: the backup export has a new format, `totp-qr`: an HTML page with one QR code per 2FA
  secret (otpauth URI) to scan with an authenticator app. Made on the computer from a backup opened with the six
  words; the QR encoder is a port of the library the firmware uses and is tested against it module by module.
- **Power saving while awake**: the main loop sleeps until the next interrupt when idle (about a quarter of the time
  awake on the idle screen instead of all of it). With no USB host (a power bank), no key for 5 s and nothing moving
  on the screen or the LEDs, the chip enters Stop 0 a second at a time, the vault still unlocked; a button wakes it
  at once, and the auto-lock and sleep timers keep their times. Console: `power`.
- **Vix's new moments**: "tamper seen!" and a scared Vix on the first unlock after a tamper event; "unknown PC" when
  a computer the device does not know asks for the encrypted link; the fox-fire (a colour picture, FULL refresh)
  after a backup is sent or the backup words are saved. Console: `ui scene foxfire|scared`.
- **Vix reads the status page**: while the computer's page is up she sits beside the clock, alert when a gauge is
  over 90 % or says it failed, suspicious over 75 %. Console: `ui page alert`.

### Fixed

- Status page `ci` source: asks `gh` for the run's `name` instead of `workflowName`, which older `gh` releases
  (2.4, Ubuntu 22.04) do not know; there the gauge showed "gh err" for every repository. Checked against a real
  repository: last run, and "gh auth" with a bad token.

### Tests and tools

- Real-browser end-to-end runs on the test computer with the board: 3 hostile focus pages and 33 sign-in flows and
  site cases in Firefox, judged by what the build can do (one hold per page without `FLOW`, the password change
  only with `NEWPW`); a case that did not run is a failure, not a pass.
- Demo video tools: `host/e2e/screencast_grim.py` (screencast on wlroots desktops), `host/e2e/video_compose.py`
  (the screen, the device's e-paper and captions in one 1080p video, plus an .srt).
- Board check `piv` (smart card: both curves, 9C signature checked on the computer, 9D key agreement compared with
  the computer's, PUK unblock). The board lock is shared by every working tree on a computer.

## 1.7.0 — 2026-12-16

Firmware and desktop app 1.7.0. A vault made with an earlier version opens unchanged; paired computers stay paired;
the link protocol is the same as in 1.6.0. A device with 1.3.0 or later updates over USB
(`release/inkvault-1.7.0.ivfw`); the bootloader is the same as in 1.5.0. From 1.2.0 or earlier, flash the `_full.hex`
once with the ST-LINK. The new status page gauges work with firmware 1.6.0 too.

### New

- **Focus timer** (menu → focus timer): four rounds of work with short breaks and a long one at the end
  (25/5/15, 50/10/20 or 15/3/10 minutes); pause, skip, stop; the screen changes once a minute. Vix works with a
  tomato and yawns over a cup on breaks. When a part ends the red LED flashes and the timer takes over a calm
  screen; the idle screen's status bar and the lock screen show it while it runs, and the device does not go to
  sleep meanwhile. Console: `focus`.
- **Vix by the time of day and the season** (geek theme): asleep with a moon at night, yawning over coffee in the
  morning, sly in the sun by day, proud with tea in the evening; a knitted hat from December to February (also
  when she peeks in from the screen's edges) with snow by day and beside her on the lock screen; stars and
  "happy new year!" on New Year's Eve. Console: `ui vix`.
- Graphics: two new faces for Vix (focused with glasses, yawning), a winter hat and eight 16x16 props, drawn as
  overlays (white is transparent) for 825 bytes.
- Desktop app: more gauges for the status page, all computed on the computer and each off until listed in
  `page_gauges`: **ci** (the latest GitHub Actions run of `page_ci_repo` through `gh` and its own login: ok,
  FAIL, run 3m), **next** (the next event of the next 24 h from `page_ics`, an .ics file or an https:// address;
  daily and weekly repeats, time zones, all-day events), **mail** (unread mail in the Maildir or the
  `imaps://` mailbox of `page_mail`; the IMAP password only from `~/.netrc`) and **cmd** (gauges printed by the
  command `page_cmd`, as JSON or `label pct text` lines). Slow sources are polled in the background with time
  limits; a failing source shows a short reason. The repository, calendar and mail are set on the Settings page,
  the command only in `settings.json`.

## 1.6.0 — 2026-12-15

Firmware and desktop app 1.6.0. A vault made with an earlier version opens unchanged; paired computers stay paired;
the new settings start as before (pc text off, clean time 10 h). A device with 1.3.0 or later updates over USB
(`release/inkvault-1.6.0.ivfw`); the bootloader is the same as in 1.5.0. From 1.2.0 or earlier, flash the `_full.hex`
once with the ST-LINK. The desktop app 1.6 still works with older firmware; it sends the status page only to 1.6 or
later.

### New

- **Status page from the computer** (link protocol 9, HOST_PAGE 0x36): a paired computer may show up to six gauges
  (label, bar, short text) and one note on the idle screen, inside an inverted "FROM COMPUTER" frame; a long note
  turns its page every 6 s. Only over the encrypted link, only while unlocked, only with the new setting **pc text**
  on (off by default; switching it on needs a hold of B4, the kernel's band says "WEAKER +PC TEXT"). Locking drops
  the page. Console: `ui page [demo]`, `ui hosttext on|off`.
- Desktop app: sends the page every 30 s with CPU, memory, temperature, disk and **usage limits** read from
  `limits.json` (named windows with percent and reset time, written by any tool), and a note from
  `python3 -m inkvault_app ctl note "text"` or `POST /api/page/note`. Setting "Send the status page"; `page_gauges` picks the gauges.

- **File manager on the device**: menu → drive files lists the vault files (name, size); OPEN shows one (name,
  size, entry; never its content), ENTRY opens its entry, DELETE deletes it after a hold of B4 on the kernel's
  "DELETE <title>" band. Showing and hiding the files on the drive is now a hold of B4 both ways. Console:
  `ui drive [open]`.
- **Files from the computer**: the USB drive is writable. A file copied onto it (up to 3900 bytes) stays in the
  device's RAM; when the writes stop the device shows its name and size, and a hold of B4 keeps it as a vault
  file (B3 drops it). The drive is then re-inserted; a lock forgets anything not kept. Console: `msc`,
  `msc save|drop`.
- **Vix at the screen's edges** (geek mode): on the idle screen the fox now and then peeks in from the right or
  the left edge, or hangs upside down from the top edge over the clock, says a word to whoever is looking and
  leaves (seven partial refreshes, first after about 3 minutes, then every 12 to 18). Console: `ui peek`.
- Settings: **clean time** (30 min, 1 h, 3 h, 10 h): how long the screen clean runs (it was always up to 10 h).
  Console: `ui cleantime <minutes>`.

### Changed

- HOST_STATUS inside the encrypted link no longer counts as activity on the device (it did only as a plain frame).

### Fixed

- Two changes from the computer in a row (a setting, then a link request) no longer leave the device on the
  "setting changed" message: a message screen never names itself as the screen to go back to.

## 1.5.0 — 2026-12-14

Firmware and desktop app 1.5.0. A vault made with an earlier version opens unchanged; paired computers stay paired.
A device with 1.3.0 or later updates over USB (`release/inkvault-1.5.0.ivfw`) and can then take the new bootloader
without the ST-LINK (`release/inkvault-1.5.0_boot.ivbl`, optional); from 1.2.0 or earlier, flash the `_full.hex` once
with the ST-LINK.

### New

- **Device proof** (link protocol v7, `firmware/LINK_PROTOCOL.md` "Device proof", `docs/SECURITY.md`). The kernel
  derives a P-256 key from the chip's hardware unique key and signs a computer's random challenge with it
  (DEVICE_PROOF, 0x34, also while the vault is locked). A computer keeps the public key from pairing and checks
  the device at every connect, before the PIN: a look-alike that copies the fingerprint picture cannot answer.
  The desktop app shows "device proof checked" or blocks the device with **Device check failed**; CLI
  `python3 -m inkvault_agent.link verify`; console `fp proof [challenge]`. A pairing made with earlier firmware
  learns the key at its next resume. HIL check `proof`; `secure` checks it while locked.
- **Bootloader self-update** (link protocol v8, `firmware/UPDATE_FORMAT.md` "Bootloader self-update"). The
  firmware replaces the bootloader with a signed `.ivbl` file (`build_flash.sh` makes `inkvault_boot.ivbl`,
  `fw_sign.py sign-boot`): the kernel stages it in flash, checks it against the installed bootloader's keys and
  version rule, and copies it to pages 0 and 1 after a B4 hold it saw itself (**NEW BOOTLOADER?**). No ST-LINK
  needed; refused once the bootloader pages are write-protected. CLI
  `python3 -m inkvault_agent.link boot-update FILE.ivbl`; console `dfu` shows what is staged; HIL check
  `bootupd` (installs a test bootloader 9 and the normal one again).
- **Vault files on the USB drive** (`app/vdrive.c`, `docs/USER_GUIDE.md` §12). The USB drive is now a 1 MB
  read-only volume generated on the fly instead of a 64 KB RAM disk. Besides `README.TXT` it has `FILES.TXT` and,
  after a B4 hold on the device (menu → **drive files** → SHOW), the vault files: notes bound to `file:<name>`
  (a VPN profile, a config file), decrypted only when the computer reads them and gone at the next lock or HIDE.
  After a change the drive stays away until the computer has polled "no medium" and had 3 s to unmount it, so
  it never keeps the old volume with stale cached files. Console `msc [eject|insert|files on|off|sector <lba>]`;
  HIL check `vdrive`.
- **Duress PIN** (`docs/USER_GUIDE.md` §5, `docs/SECURITY.md` §6.5). An optional second PIN (Settings →
  duress PIN): entered instead of the PIN, it erases the vault and opens a new, empty one with that PIN and the
  same settings. Checked at every wrong PIN whether set or not, costs no attempt, must differ from the PIN.
  Console `vault duress <PIN>|off`; HIL check `duress` (`hil.py --wipe`: backs the vault up and restores
  it, entering the six test words on the word picker with emulated buttons).
- **FIDO2 security key and passkeys** (build option `FIDO=ON`, `docs/SECURITY.md` §6.9, `docs/USER_GUIDE.md`
  §10c). A USB HID interface (CTAPHID) with a CTAP 2.0 authenticator in the kernel: makeCredential,
  getAssertion, getNextAssertion, selection; ES256 on the PKA; packed self attestation. User verification is
  the unlocked vault, user presence a B4 hold seen by the kernel with the site's name in the kernel band
  ("NEW PASSKEY", "SIGN IN"). Credential keys are derived from the vault key and the hardware unique key and
  never stored; passkeys (discoverable credentials) are vault entries of a new type `passkey` (site, user,
  credential id: nothing secret), kept out of backups and never changed over the link. Console `fido`; HIL
  checks `fido` (python-fido2) and `webauthn` (Firefox against a local WebAuthn test site,
  `host/e2e/webauthn_site.py`); fuzz target `fuzz_fido`.

### Changed

- **The firmware package holds the bootloader update files** (`inkvault-<version>_boot.ivbl`, signed like the
  firmware) for the bootloader self-update.
- **The e-paper driver is part of the kernel.** The application hands it the two frame planes, the refresh kind
  and one of its fixed waveforms through kernel calls (`app/epd_ssd1680.h`); SPI1 and every GPIO port are out of
  the application's reach (MPU regions 6 and 7 now cover APB1 + TIM1 and APB2 after SPI1, USB included). The
  kernel's confirmation band is written after the application's frame, so a hostile application can no longer
  hide it. Buttons and LEDs go through two kernel calls (`app/kio.h`). Console `mpu test spi|gpio|fbkernel`;
  HIL check `isolation`.
- A request on the device screen that the kernel also confirms takes the B4 hold only once the kernel has
  counted it (its band was up); a hold that came too early asks for one more ("hold B4 again"), instead of
  being refused by the kernel afterwards.
- **The entry list is rebuilt in slices** of at most 4 ms from the main loop (after an unlock and every change
  from the computer) instead of in one go, so the display, USB and the buttons keep running with hundreds of
  entries (about 145 ms in one piece with 446 before). The screen keeps its picture until the list is complete;
  the selection and the entry being typed stay bound to their entry id. Console `ui build`, development
  `entry bulk <n>` / `entry bulk del`; HIL check `listbuild`.
- ECDSA P-256 signing and verification moved into the kernel's `crypto/ecc_p256.c` (shared by the smart card
  and the device proof).
- **Bootloader 3**: the update commands are parsed without the C library (no `strcmp` / `strtoul`): 1.2 KB
  smaller, 14.7 KB of the 16 KB write-protectable group. Flash the `_full.hex` once with the ST-LINK to get it;
  bootloader 2 keeps working with signed 1.5 images.

## 1.4.0 — 2026-12-13

Firmware and desktop app 1.4.0. A vault made with an earlier version opens unchanged; paired computers stay paired.
A device with 1.3.0 updates over USB (`release/inkvault-1.4.0.ivfw`); from 1.2.0 or earlier, flash the `_full.hex` once
with the ST-LINK.

### New

- **The kernel's own words on the screen** (`app/kband.c`, `docs/HARDENING.md` §10). While the device waits for
  a B4 hold, the privileged kernel writes a black band with two white lines over the top of every refresh,
  built from what it will really allow: `DELETE` + the entry title it reads from the vault, `SET CLOCK (UTC)` + the
  date and time, `UPDATE FIRMWARE`, `PAIR A COMPUTER`, `WEAKER SETTINGS` + the new values, and so on. The hold
  counts only once the refresh carrying the band has finished. The display commands go through a kernel call
  for this; DMA planes are allowed only while D/C selects data.
- **Settings that protect less need a hold.** A later auto-lock (or none) and the USB-loss lock off are stored
  only after a B4 hold on the band: BACK shows **SAVE SETTINGS?**, B3 keeps the old values. Stricter values are
  stored as before. The kernel refuses such a save from the application without the hold.

### Changed

- **Smaller firmware.** ST's HAL/LL drivers, the screens, the development console and the games are compiled
  with `-Os`; crypto, the vault, the kernel and the link keep the preset's level. The development image with
  every option went from 96% to 84% of the 472 KB slot.
- `firmware/tools/build_matrix.sh` builds every option combination and prints the slot use;
  `firmware/tools/remote.sh matrix` runs it on the development host.
- `firmware/tests/host/test_floor.c` also runs on ARM64 hosts (no `MAP_32BIT` there).
- **Final-device notes corrected** (`docs/HARDENING.md` §3–5, `firmware/UPDATE_FORMAT.md`): only WRP group 0
  (pages 0 and 1) may be write-protected. One WRP bit covers two pages on the STM32C5A3, and the version floor page
  (page 3) shares its group with page 2. A protected floor page would stop every newer update after the manifest is
  erased. The bootloader code is under 16 KB; `build_matrix.sh` checks it still fits.
- The development console's `fb` dump also carries the kernel's band, and `fb_png.py` draws it.
- `firmware/tools/screens.py` scripts can `spawn` a host command (a fill request, the HID capture);
  `media/screens/scripts/fill.txt` records the new fill GIF in the README.

### Tests

- `host/e2e/hw_checks.py band` on the board: the band appears, a hold before it does not count, the weaker-settings
  confirmation (UNDO keeps, a hold stores, a stricter value needs nothing).
- `firmware/tools/ecc_cut.py` cuts a manifest or floor page erase, or the programming of one flash word, with a
  reset over SWD (user flash only). An interrupted programming left a double ECC error; the bootloader erased the
  page at the next start and came up in update mode. An interrupted page erase left no ECC error.

## 1.3.0 — 2026-12-13

Firmware and desktop app 1.3.0. A vault made with 1.2 (or earlier) opens unchanged; paired computers stay paired.
**Coming from 1.2.0 or earlier, flash the `_full.hex` once with the ST-LINK** (`FLASHING.txt`): older devices have
no InkVault bootloader yet. After that, updates go over USB.

### New

- **Signed firmware and a bootloader of its own** (`firmware/bootloader/`, `firmware/UPDATE_FORMAT.md`).
  - **Flash layout:** a 32 KB bootloader area at `0x0800 0000` (code, then the version floor page), the
    manifest at `0x0800 8000`, the firmware at `0x0800 A000` (472 KB slot). The vault stays in bank 2.
  - **At every start** the bootloader checks the firmware's manifest: an ECDSA P-256 signature on the PKA, plus
    the SHA-256 of the image on the HASH engine. Only then does it start the firmware.
  - **USB updates** go only through it. It is a USB serial port "InkVault update", so no DFU driver or udev
    rule is needed.
  - **An update file (`.ivfw`)** is a signed manifest with a hash of every 8 KB page, followed by the image.
  - **Before anything is erased**, the bootloader checks the signature and refuses unknown keys. A release
    bootloader also refuses development images and older versions.
  - **While writing**, every page is checked against its signed hash; the manifest is written last.
  - **An update that is cut off** leaves the device in update mode until a good file arrives. B1 + B4 held at
    power-up also starts update mode without the firmware. A flash word left with a double ECC error by lost
    power, in the manifest or floor page, is erased by the bootloader's NMI handler instead of stopping the device.
  - Signatures with r or s outside 1 … n−1 are refused before the PKA sees them.
  - **Release package:** the release bootloader trusts only the release key (id `875574c4095cdfca`). The
    development bootloader also trusts a public development key that every build is signed with.
  - **Version floor (anti-rollback):** the release bootloader keeps the highest version it has started or
    installed in its own last flash page (`0x0800 6000`), which an update never erases. Older images are refused
    even after an update that was cut off on purpose erased the manifest of the installed firmware.
- `python3 -m inkvault_agent.link update FILE.ivfw` asks the running device for update mode (hold B4) and sends the
  file. `build_flash.sh` signs every build (`inkvault.ivfw`, `inkvault_full.hex`, `SIGN_KEY=`, `BOOT_RELEASE=1`).
  The other modes:
  - `flash` writes bootloader + firmware over SWD;
  - `flash-usb` sends the signed file;
  - `rom-usb` uses ST's ROM DFU.

  `firmware/tools/fw_sign.py` (pure Python) signs, checks and makes keys.
- Desktop app: **Settings → Device → Update firmware…** sends a release `.ivfw`. It asks the firmware for update
  mode (hold B4), waits for the bootloader and shows the progress; a device already waiting in update mode is
  written directly. Before sending anything, it refuses a file it cannot check, a key the device does not trust,
  or a version below the device's floor.
- Console `dfu` (now also in the release build) shows the bootloader, the signature of the running firmware and
  whether ST's ROM DFU is reachable. `dfu enter` starts update mode; `dfu rom` (development builds only) starts
  ST's ROM DFU.
- **Screen cleaning in the settings.** Settings → screen clean → START runs the panel cleaning that was a
  console command (`epd restore`): full refreshes in black, red, white and patterns until any button, at most
  10 hours. The press that stops it does nothing else; the vault still locks on time; a screen the owner must
  see (a request from the computer) stops it. Hardware check `clean`.
- **Moving in and out.** Long notes: a note keeps up to 3900 bytes (link protocol 6, APPEND: the computer adds the
  rest of a note to the entry it has just added; the kernel checks it again). The CSV import keeps long notes
  whole. **SSH keys**: `import-ssh` (desktop app: Vault → Import SSH keys) stores every private key of `~/.ssh`
  as a note "ssh <file>" with one hold; the files are not touched. **Export**: an encrypted backup opened on
  the computer with the six words (`export`, `export-ssh`, desktop app: Backup → Export) becomes a CSV for
  Chrome / Edge / Firefox / Safari, Bitwarden or KeePassXC, a printable text, the vault JSON that `load-vault`
  reads back, or the SSH key files again (0600, never overwriting). `load-vault` now carries notes, 2FA-only
  entries and pins, so an export loads into a device again.
- Desktop app backups are named `*.ivbak` (older `*.pbbak` files are still listed).

### Security

- **Approvals the kernel sees itself.** The privileged kernel watches B4 on its own (SysTick, 1 kHz) and locks the
  configuration of the button pins until the next reset (GPIO lock register, nothing persistent). An approval
  screen arms the kernel with its operation and value; only a B4 hold that starts after that lets exactly this
  operation through, once. Without it the kernel refuses an application call to: enter the USB update mode,
  change the clock by more than 300 s in total, store a newly paired computer, delete or change a stored entry,
  write the records of a restore, sign or replace the smart-card key, or reset its PIN. A bug in the USB stack or
  the link code can no longer approve anything by itself (`docs/HARDENING.md`, section 10).
- The clock rule of `SET_TIME` (small corrections free up to 300 s in total, larger ones only as confirmed) is
  enforced by the kernel as well; the console's `time set` stays in development builds only.

### Changed

- Settings → **update**: hold UPDATE (B4) instead of a click. It now restarts into the InkVault bootloader's
  signed update mode instead of ST's ROM bootloader, which the release build no longer starts.
- Release package: `<name>_full.hex` (bootloader + firmware, for the ST-LINK) and `<name>.ivfw` (update file)
  instead of `.bin` / `.hex`; the `.elf` files stay.

### Tests

- `host/e2e/hw_checks.py signed` on the board. It sends the bootloader each of these:
  - a file with a broken signature;
  - a file signed with an unknown key;
  - a file with a damaged page;
  - a transfer cut off after 100 KB.

  All of them are refused; the first two leave the installed firmware running. Then the good file installs in
  about 8 s, and the vault and the clock are kept. `hw_checks.py update` now goes through the signed update
  mode. Tried by hand:
  - a cut-off update followed by a reset comes back in update mode;
  - firmware changed in flash over SWD is not started;
  - the release bootloader refuses development-key files and development images.
- `host/inkvault_agent/tests/test_fwupdate.py`:
  - the signatures against the `cryptography` package and RFC 6979;
  - the manifest layout against the C header;
  - damaged files;
  - the update protocol against a model of the bootloader.

- `host/inkvault_agent/tests/test_migrate.py`: long notes, SSH keys (Ed25519, ECDSA with a passphrase, RSA 4096,
  PEM) through import, a backup in the device's format and export byte for byte, every export format read back
  by the CSV importer, the JSON export loaded back; `host/e2e/hw_checks.py migrate` does it on the board with a
  real device backup (development build: `backup testkey` sets a test backup key from word numbers).
- `firmware/tests/host/test_kconfirm.c`: the kernel's confirmation logic on the PC (hold length, a hold from
  before the screen, wrong operation or value, expiry, tampered pin configuration, the clock rule).
- Console `kc` / `kc test` and `host/e2e/hw_checks.py kconfirm`: on the board, every gated call from the
  application without a hold is refused and the button pins cannot be reconfigured.
- `firmware/tools/check_kapi.py` checks only the objects of the last link.

## 1.2.0 — 2026-12-12

Firmware and desktop app 1.2.0. A vault made with 1.1 (or any earlier 0.x with the same vault format) opens
unchanged; paired computers stay paired. The desktop app has no changes beyond its version number.

### New

- **Firmware update from the device**: settings → update asks the PIN (checked like an unlock; B3 + B4 cancels),
  locks the vault, shows **UPDATE MODE** with the version and the device fingerprint, and restarts into ST's USB
  bootloader once the e-paper holds that screen. Console `ui update show` draws the screen without restarting.
- `build_flash.sh flash-usb` works without STM32CubeProgrammer: with `dfu-util` it writes the image, reads it back
  and compares, then starts it; it no longer needs an ST-LINK tool on the computer. Hardware check
  `hw_checks.py update` (in `hil.py`): PIN, cancel, bootloader, the update over USB, the vault kept.

### Fixed

- Entering the USB bootloader (both from the settings and after "UPDATE FIRMWARE?") erases the RAM in hardware
  first, as the fault trap does; before, a key of an unlocked vault could still be in RAM when the bootloader,
  which can read memory, started.

## 1.1.0 — 2026-12-12

Firmware and desktop app 1.1.0. A vault made with 1.0 (or any earlier 0.x with the same vault format) opens
unchanged; paired computers stay paired. The desktop app has no changes beyond its version number.

### New

- **Device fingerprint on the lock screen.** A small mirrored 5 × 5 picture and a code such as `fp 7K3Q-9XAB`
  (Crockford base32, no I, L, O or U) replace the old "device XXXX-XXXX" line, which was a hash of the chip's
  unique id (readable over SWD). The new value comes from the hardware unique key (SAES with DHUK) inside the
  kernel: the key's output never leaves it, only 5 public bytes do (new kernel call `devfp_get`, cached after the
  first use). It does not touch any vault key. The about screen shows it as well, so the owner can write it down;
  console `fp` prints the code and the picture (all builds, also the demo build). Code and picture are
  host-tested (`firmware/tests/host/test_fp_art.c`).
  The code differs from the old line: note the new one.
- **packer**, a fifth game (`GAMES=ON`): push data blocks around a 4 x 4 grid (B1 up, B4 down, B2 left, B3 right);
  two equal blocks that meet pack into one twice the size, from 1K up to the 2M goal and beyond. A new block comes
  in after every push that moved something; the game is over when nothing moves. Logic host-tested (pack rules in
  all four directions, no block packed twice in one push, game over, determinism; a scripted player makes a 128K
  block in every one of 100 games); console `packer [start|state|quit]`.
- The main menu leaves out its hint lines when the rows reach the soft keys (14 rows with games and the encrypted
  link).

### Fixed

- The kernel calls that write entries refuse the password date (field tag 15) from application code; before,
  only the link refused it from a computer. (The date still follows the device clock, and a restore keeps the
  dates stored in the backup.)
- A password change in a record with no room left for the 7 date bytes is saved without the date instead of
  being refused.

### Tools

- `release/firmware.sh` builds the firmware release package (both builds, debug information stripped,
  `SHA256SUMS`, `FLASHING.txt` now also with ST's OpenOCD), refusing warnings and home paths.

## 1.0.0 — 2026-12-12

First stable release: firmware and desktop app 1.0.0. A vault made with 0.15 (or any earlier 0.x with the
same vault format) opens unchanged; paired computers stay paired.

### New

- **Password age.** The device notes when a password was set (public field tag 15, stamped by the device itself
  whenever a write brings a different password and the clock is set; a computer can neither give nor remove it).
  The entry screen shows "3 d ago" / "14 mo ago" on the password line, the password check lists passwords set
  over a year ago as **old** (`~`), and the desktop app shows the date and an "old" tag.
- **Long notes** turn their pages every 4 s while SHOW stays held ("1/2" on the note line).
- **defrag**, a new game (`GAMES=ON`): a read head bounces a ball into rows of fragmented blocks; bad sectors
  never break.
- **worm**, a new game (`GAMES=ON`): a worm crawls through memory, eats data packets and grows; it dies on the
  edge, on itself or on a firewall cell (one more per level). B2 / B3 turn left / right relative to the heading.
  Logic host-tested (a scripted player reaches length 20 in every one of 100 games); console
  `worm [start|state|quit]`.
- The falling-blocks game is now called **stack** (menu row and console command `stack`).
- **Desktop app in the device's look**: terminal style, monospace, inverted selection bars, dotted rules, light and
  dark themes, the entry editor beside the list (a side panel in narrow windows), Vix in the empty vault.

### Fixed

- Pressing another key while SHOW is held could leave a password or note on the screen after SHOW was released
  (the release went to another screen), and the other key still did its job afterwards (BACK left the entry, a held
  BACK pinned it, QR and TYPE opened their screens). Any other key now only hides the secret: the rest of its
  gesture and of SHOW's is dropped, and the secret is hidden as soon as SHOW is up. Development command
  `over <a> <b> [ms]` (hold one key, press another on top) tests it; hardware check `notes` uses it.
- Removing a password also removes its date. `vault check` says "(N rows shown)" only when rows were cut.
- CSV import: notes were cut to fit a plain request, so long notes failed on the encrypted link; line breaks
  inside quoted CSV fields ("\r\n") showed as '?' on the device.
- The desktop app no longer offers a note for identity profiles, cards and 2FA-only entries (the device does not
  show notes there).
- `entry pin <id>` needs `on` or `off`.
- The simulated device of the desktop app gives its demo passwords made-up ages, so the "old" tag shows in a demo.

## 0.15.0 — 2026-12-11

Firmware and desktop app 0.15.0. A vault made with 0.14 opens unchanged; paired computers stay paired.

### New

- **List order setting** (settings → list order, console `ui order az|added`): the entry list A-Z by title
  (case ignored; equal titles in the order they were added) instead of the order the entries were added. The
  selection stays on its entry when the order changes. Stored in the free bit 7 of the second settings byte,
  so a vault made with 0.14 opens with the order it had. The settings screen now scrolls (14 rows, 12 shown).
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
- **Notes on the device**: an entry's note (a note entry, or the note of a login) is shown while SHOW (B2) is
  held, wrapped to the screen, and cleared on release like the password; before, notes were stored but never
  shown on the device. The desktop app writes notes (write-only, up to 160 characters) and new "Note" entries; it
  only learns that a note exists, never its text.
- **Import**: the secure notes of Bitwarden, Proton Pass and LastPass exports become note entries, and favourites
  (Bitwarden, 1Password, LastPass) are pinned (firmware 0.15; older firmware gets them unpinned).
- **Pinned entries**: hold BACK on an entry (or the desktop app's entry editor, or `entry pin <id> on|off`) to keep
  it at the top of the list in either order; its tag gets a folded corner. New public field tag 14 (any entry type,
  carried by backups); the app lists pinned entries first. Hardware check `hw_checks.py pin`.
- **Vault storage on About**: "24 entries, 3% full" (entries a backup would hold; live records against the whole
  flash store). Console `ui` prints the same line while unlocked.
- **Hardware-in-the-loop runner** `host/e2e/hil.py`: flashes the dev build, then the board e2e and every hardware
  check in one go (`--quick`, `--demo`, `--desk`, `--report FILE`), with a PASS / FAIL / SKIP table.
- firewall: a burst marks the spot of the last hit.
- Hardware checks `hw_checks.py games` (moves, fire, steps, pause, quit, lock) and `order` (A-Z, selection,
  letter jump) on the board.

### Fixed

- The entry list keeps the selected entry (not just the row number) when the list is refreshed from the console.
- The CSV import no longer drops secure notes as "not a login".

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
