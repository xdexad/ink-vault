# Test results

Measured on the NUCLEO-C5A3ZG (STM32C5A3ZGT6, 144 MHz from the 48 MHz HSE, firmware 0.15.0 to 1.7.0) with the
WeAct 2.9" black/white/red e-paper module, unless a line says otherwise. Every number here can be
reproduced with the console command or script named next to it; the board-side suites run from a second
computer over the ST-LINK (`firmware/tools/remote.sh`).

## 1. Test suites

| Suite | What it covers | Result |
|---|---|---|
| `host/e2e/regress.sh` | link library, host agent, desktop app, demo sites, e2e harness, e2e against the simulated device | all passed |
| `host/e2e/run.py --backend board` | the same e2e cases against the real device over USB (unlock, list, fill, 2FA, pairing, encrypted link, backup, lock), on the privilege-split build | 55 of 55 passed |
| `firmware/tests/host/run*.sh` | firmware modules compiled for the PC: vault, entries log, vault drive, link parser, fill policy, OTP, base32, password generator, settings, CCID / PIV, USB descriptors | all passed |
| `firmware/tests/fuzz/run.sh` | COBS decoder, link frame parser (in its sandbox wrapper), entry change (PUT) field checks against an independent walk, host status packets, CCID / PIV messages | no crash, no sanitizer finding (0.14.0: 50 000 inputs per target, 12 500 CCID sessions; 1.1.0: 3 000 000 inputs per target and 750 000 CCID sessions, plus 1 000 000 with the flow grant and change password built in). The long 1.1.0 run first stopped twice on the test's own checks, not on the firmware: random bytes (a device public key, SECURE ciphertext) happened to contain the fake secrets' "PW-" marker, and an expectation outlived the request it was made for; both checks were corrected and the run repeated |
| `host/e2e/hw_checks.py usb msc lockcycle enroll usbloss idle secure` | USB re-enumeration, USB drive, lock cycles, pairing, cable pulled during a request, idle lock, encrypted link only | passed (`usb`, `msc`, `lockcycle`, `usbloss`, `secure` repeated on the 0.14.0 build) |
| `host/e2e/hw_checks.py put` | entry add / change / delete over the encrypted link: 7 malformed requests refused at once (truncated field, control byte in a password, a field twice, card number failing the checksum, key record, bad generate marker, no title), 3 valid ones confirmed and deleted again | passed, also on the privilege-split build; `gate` (the app gate) too |
| `host/e2e/hw_checks.py import pwcheck` | import: three synthetic logins with one confirmation, the next new entry asks again, a change under the grant still asks, counts 0 and 251 refused; password check: two equal passwords form one group, `letmein1` is reported as well known, no password reaches the console | ok |
| `host/tests/security/check_demo_build.py link` and `uart` on the `DEMO=1` release build | USB layout without a debug console, ENTER_DFU only after the owner's hold (no reboot after CANCEL), unconfirmed clock changes capped at 300 s; the UART console lists no development command and refuses `press`, `vault`, `entry`, `type` | link 10 of 10, UART 6 of 6 |
| `host/e2e/hil.py` (0.15.0 development build; runs of 2026-12-11) | flash, the board e2e cases, every hardware check above plus `games`, `order`, `pin` (pinned entries by console, hold BACK and over the link; a key record is refused without a fault), `notes` (a note appears only while SHOW is held and the screen afterwards equals the one before), `settings` (list order and theme over the link, a refusal keeps them), and `--demo` (release build checklist, then the development build back) | e2e 0 failed; all 14 hardware checks passed (`pin` after a fix found by this run: pinning the smart-card key record faulted); demo checklist passed |
| `host/e2e/hil.py --only hw:…` (runs of 2026-12-11/12 on the 1.0 feature builds: password age, the defrag and worm games, note pages) | `pwage` (a new password is stamped with the device time, 400 days later it is listed as old, clock and vault put back), `pwcheck` with the new summary line, `notes` incl. a 24-line note over two pages, `pin`, `games` (stack, firewall, defrag, worm) | all passed |
| `host/e2e/hil.py --demo` (1.0.0 development build, commit 2023fc7; run of 2026-12-12) | flash, the board e2e cases, all 15 hardware checks (`usb`, `msc`, `lockcycle`, `usbloss`, `put`, `import`, `pwcheck`, `games`, `order`, `pin`, `notes` incl. a key pressed while SHOW is held, `pwage`, `settings`, `gate`, `secure`) and the `DEMO=1` release build checklist | 18 of 18 steps passed in 24 min: e2e 0 failed, every hardware check passed, demo checklist passed |
| the published 1.0.0 binaries (`inkvault-firmware-1.0.0.tar.gz` from the GitHub release, checksums verified, written with OpenOCD and verified) | `release/inkvault-1.0.0.elf`: `check_demo_build.py uart` and `link`; `dev/inkvault-1.0.0-dev.elf`: boots as v1.0.0 (commit 2023fc7), then `hil.py --no-flash --quick` (12 hardware checks) | UART 6 of 6, link 10 of 10; 12 of 12 hardware checks passed |
| `host/e2e/hil.py --demo --elf … --demo-elf …` on the published 1.1.0 binaries (`inkvault-firmware-1.1.0.tar.gz`, checksums verified, flashed as they are; run of 2026-12-12) | flash, the board e2e cases, all 16 hardware checks (the 15 of 1.0 plus `fp`: code and mirrored picture, the lock screen shows it, the same code after a reset), then the release build `check_demo_build.py uart` + `link` and the development build back | 19 of 19 steps passed, 24 min |
| `host/e2e/hw_checks.py update` (development build after 1.1.0; run of 2026-12-12) | settings -> update asks the PIN, B3 + B4 cancels back to the settings; with the PIN the vault locks, UPDATE MODE stays on the e-paper and the chip restarts into ST's USB bootloader (0483:df11, 22 s with the full refresh); `build_flash.sh flash-usb` writes the 437 584-byte image with dfu-util, reads it back identical and starts it; the vault is unchanged (same entries and storage) and unlocks with the same PIN; the RAM is erased in hardware before the restart | passed, 149 s |
| `host/e2e/hil.py --demo --elf … --demo-elf …` on the published 1.2.0 binaries (`inkvault-firmware-1.2.0.tar.gz`, checksums verified, flashed as they are; run of 2026-12-12) | flash, the board e2e cases, all 17 hardware checks (the 16 of 1.1 plus `update`, which writes the package's development file again over USB DFU), then the release build `check_demo_build.py uart` + `link` and the development build back | 20 of 20 steps passed, 27 min |
| `host/e2e/hil.py --demo` (development build after 1.2.0 with the kernel's own approvals; run of 2026-12-12) | flash, the board e2e cases, the 17 hardware checks of the 1.2.0 run plus `kconfirm`, the `DEMO=1` build with `check_demo_build.py` | 20 of 21 steps in one run; `update` failed in the test, not the device: it held B4 while a full refresh still delayed the screen that arms the kernel. The check now waits until the kernel reports the screen armed; `kconfirm` and `update` then passed in the same order |
| `host/e2e/hw_checks.py migrate` (development build with link protocol 6; run of 2026-12-12) | two new SSH keys (Ed25519, RSA 4096) and a 3.6 KB note imported with one hold, long notes sent in pieces with APPEND; APPEND to an older entry and to a new entry that is not the last one refused (status 4); a backup made by the device and opened on the computer with the test words: the note whole, both key files identical byte for byte, the RSA public key rebuilt; a browser CSV of it read back; the entries deleted again | all passed. A 3.7 KB note on the device: pages turn while SHOW is held, entry screen drawn in 52 ms at most, no fault |
| `host/e2e/hw_checks.py signed` and `update` (1.3.0 development build with the InkVault bootloader; runs of 2026-12-12) | The bootloader refuses three files and keeps the installed firmware valid: a broken signature, a key it does not know, and one changed page (the old firmware is already erased at that point). A transfer cut off after 100 KB is abandoned. The good file installs in 7.7 s and starts checked; the vault and the clock (2 s) are kept. `update`: settings -> update with the PIN restarts into update mode (22 s), `flash-usb` sends the `.ivfw`, and the vault is unchanged. By hand: a cut-off update and a reset come back in update mode with no firmware started; firmware with one bit changed over SWD is not started (update mode instead); the release bootloader refuses a development-key file and a release-signed development image, takes the release file and refuses nothing else | all passed |
| `host/e2e/hil.py --demo --elf … --demo-elf …` on the 1.3.0 release binaries (`inkvault-firmware-1.3.0.tar.gz`, commit 3ed06f1, flashed as they are with their bootloaders; run of 2026-12-13) | flash, the board e2e cases, 20 hardware checks (`usb`, `msc`, `lockcycle`, `usbloss`, `put`, `import`, `pwcheck`, `games`, `order`, `pin`, `notes`, `pwage`, `fp`, `settings`, `gate`, `secure`, `kconfirm`, `migrate`, `clean`, `signed` with r = s = 0 and r = s = n refused, `update` over the InkVault bootloader), the `DEMO=1` release build with the release bootloader and `check_demo_build.py` (`dfu enter` / `dfu rom` enter nothing) | 24 of 24 steps passed, 31 min |
| `host/e2e/hil.py --demo` on the 1.4.0 development tree (drivers, screens, console and games at `-Os`; the kernel's band; run of 2026-12-13) | flash, the board e2e cases, 21 hardware checks (the 1.3.0 list plus `band`), the `DEMO=1` build and `check_demo_build.py` | 25 of 25 steps passed, 33 min |
| `host/e2e/hil.py --demo --elf … --demo-elf …` on the 1.4.0 release binaries (`inkvault-firmware-1.4.0.tar.gz`, commit 7deef8c, flashed as they are with their bootloaders; run of 2026-12-13) | flash, the board e2e cases, 21 hardware checks (the 1.3.0 list plus `band`), the `DEMO=1` release build with the release bootloader and `check_demo_build.py` | 25 of 25 steps passed, 33 min |
| `host/e2e/hil.py --demo --elf … --demo-elf …` on the 1.5.0 release binaries (`inkvault-firmware-1.5.0.tar.gz`, commit b8caf6a, flashed as they are with their bootloaders; run of 2026-12-14) | flash, the board e2e cases, 28 hardware checks (new since 1.4.0: `proof`, `fido`, `isolation`, `listbuild`, `vdrive` and `bootupd`, which installs a test bootloader 9 over USB and the normal one again), the `DEMO=1` release build with the release bootloader and `check_demo_build.py` | 30 of 31 steps passed, 39 min. `fido` failed in the test, not the device: the published binaries are built without `FIDO`, and the check did not yet skip such a build. With the check corrected it reports "not in this build" on the same image |
| `host/e2e/hil.py --demo --elf … --demo-elf …` on the 1.6.0 release binaries (`inkvault-firmware-1.6.0.tar.gz`, commit dc43e5c, flashed as they are with their bootloaders; run of 2026-12-15) | flash, the board e2e cases, 31 hardware checks (new since 1.5.0: `page`, the status page from the computer; `files`, the file manager; `drivewrite`, files copied onto the drive from the computer), the `DEMO=1` release build with the release bootloader and `check_demo_build.py` | 29 of 34 steps passed, 38 min. The five failures were in the test harness, not the device: `fp`, `proof`, `secure`, `page` and `bootupd` reset the board or build a test bootloader with `build_flash.sh`, which rebuilt in a build directory configured from another checkout and stopped. `build_flash.sh reset` no longer builds, and a build directory from another checkout is configured again. Run again on the same image: `fp`, `proof`, `page`, `bootupd` passed; `secure` first held B4 before the kernel's band was up (the pairing was refused), and with the check waiting for the band it passed twice |
| `host/e2e/hil.py --demo --elf … --demo-elf …` on the 1.7.0 release binaries (`inkvault-firmware-1.7.0.tar.gz`, commit a73fe99, flashed as they are with their bootloaders; run of 2026-12-16) | flash, the board e2e cases, 33 hardware checks (new since 1.6.0: `vix`, Vix by the time of day and the season; `focus`, the focus timer) and the `DEMO=1` release build with the release bootloader and `check_demo_build.py` | **36 of 36 steps passed**, 45 min. The same tree as a development build passed 36 of 36 the day before (after a reboot of the test computer, whose USB port had stopped enumerating the board, error -71) |
| `host/e2e/hw_checks.py band` (1.4.0 development build; run of 2026-12-13) | The kernel's band appears 1.1 s after arming; a B4 hold that ends just after the band appears is not counted, the next one is. The frame-buffer dump shows the band ("DELETE" + the entry title) over the screen. Settings: a later auto-lock asks SAVE SETTINGS? under the band "WEAKER SETTINGS / lock 2m usb on"; UNDO keeps the stored value, a hold stores it, a stricter value is stored without a question | passed |
| `firmware/tools/ecc_cut.py --page manifest --program --boot` (1.4.0 development build; run of 2026-12-13) | A reset from the core (SYSRESETREQ) while the manifest page is erased: FLASH_OPSR reports a page erase interrupted, the page reads back erased with no ECC error (also with NRST from the ST-LINK). A reset while the first 128-bit word of the erased page is programmed (150 delay loops): double ECC error, FLASH_ECCDETR `0x80000800`. Let run, the bootloader erases the page in its NMI handler and starts in update mode (USB port "InkVault update"); the firmware flashed again starts checked | passed |
| build matrix (`firmware/tools/build_flash.sh`) | default, `SECURE=OFF`, `CCID FLOW NEWPW GAMES`, `DEMO=1`, `DEMO=1` with all options, each with the bootloader and a signed `.ivfw`; `firmware/tools/check_kapi.py` after each build (application code reaches the kernel only through its kernel calls) | 0 warnings, check passed in each; the largest image (all options, development) fills 96% of the 472 KB slot |

## 2. Known-answer tests (boot and console `selftest`)

| Test | Source of the vector | Result |
|---|---|---|
| SHA-256 "abc" | FIPS 180-2 | ok |
| HMAC-SHA1 | RFC 2202 test case 1 | ok |
| HMAC-SHA256 | RFC 4231 test case 1 | ok |
| AES-256-GCM | GCM specification test cases 14 and 16, plus a tampered tag that must be rejected | ok |
| AES-256-GCM odd lengths 0..23 bytes | encrypt / decrypt round trip | ok |
| SAES with the hardware unique key | same input gives the same output across resets | ok |
| TOTP | RFC 6238 appendix B, all 18 vectors (SHA-1, SHA-256, SHA-512 at six times) | 18 of 18 |

A failed self-test blocks unlocking.

## 3. Speed

| What | Time | How |
|---|---|---|
| AES-256-GCM, 1 KB | encrypt 439 µs, decrypt 444 µs (about 2.3 MB/s) from the unprivileged main loop through a kernel call (395 / 400 µs before the privilege split) | `selftest bench` |
| SHA-256, 1 KB | 100 µs through a kernel call (91 µs before the privilege split) | `selftest bench` |
| RNG, 1 KB | 22 ms (ST's candidate NIST configuration; a GCM nonce costs about 0.3 ms) | `selftest bench` |
| drawing a full screen into the frame buffers | 3.9 ms for the entry list (10.7 ms before the drawing code was built with `-O2`); slowest frame over the whole board e2e suite 7.9 ms (47 ms before the list stopped decrypting every entry again after each fill's history record) | `ui draw` (slowest frame per screen), `info` line `draw` |
| e-paper fast refresh | 0.73 s | boot log `[epd] fast refresh done` |
| main loop, longest pass | 13.5 ms while the console prints the full help text (3.7 ms before the privilege split: the unprivileged main loop waits for the UART when the 2 KB output ring is full instead of sending itself; 174 ms before console output became interrupt driven); 16 ms over the whole board e2e suite in the fill request, unchanged by the split (23 ms before each entry was decrypted once instead of up to three times for the look-alike and site checks) | `info`, line `loop` (per task); `usb`, line `link` (slowest command) |
| import of 250 entries (CSV, one confirmation) | 4.8 s from the command to the last entry, encrypted link | `python3 -m inkvault_agent.link import-csv` with 250 synthetic logins |
| password check | 14 ms for 22 passwords, 132 ms for 269 (two groups of five equal passwords found) | `vault check` |
| entry list rebuild (after unlock or a change) | 89 ms for 274 entries (183 ms before the 2FA mark came from the same decryption) | `ui open 1` right after `vault unlock`, `info` |
| fill in a real browser: hotkey → request on the e-paper | 1.4 s (Firefox on the uConsole, ARM64, rules without the language model; the first fill after the browser's accessibility is switched on takes about 44 s while Firefox builds its accessibility tree, which `host/tools/uconsole.sh demo-ready` does in advance with dry runs) | `host/e2e/rehearsal.py --card` on 1.2.0, run of 2026-12-12 |
| fill: B4 held → typed and submitted | 1.5 s for user name + password, 1.4 s for a card (number, expiry, name), 3.4 s for an 8-field address form; a look-alike host is refused in 0.6 s with nothing typed; 6 of 6 demo steps passed (sign-in, sign-in with 2FA in one hotkey, look-alike, checkout, card, manual typing from the device menu) | same run |
| link round trip (PING, 0–256 bytes) | 3.35 ms | `firmware/LINK_PROTOCOL.md` |
| vault: create / unlock | 25 ms / about 1 ms | `firmware/VAULT_DESIGN.md` |
| flash: erase a page / program 8 KB | 3 ms / 14 ms | `nvm test` |

## 4. Real-time clock

| What | Result | How |
|---|---|---|
| setting the clock from the computer | within 2 ms of the computer's clock (offset −0.1 ms right after setting, +1.5 ms on the next reading) | `firmware/tools/rtc_cal.py settime`, then `offset` |
| smooth calibration | −487.3 … +488.3 ppm in steps of 0.95 ppm; set values read back as entered (−12.5 → −12.40, +100 → +100.14) | `time cal <ppm>` |
| drift measurement | `rtc_cal.py measure --minutes N --apply` compares the device clock with the computer's at the start and the end and sets the calibration | — |
| wake from Standby by the RTC | `sleep 10`: the device enters Standby, the wake-up timer starts it again and the boot log says "woken by the RTC wake-up timer" | console `sleep <s>` |

## 5. Protection features

Each was triggered on purpose on the board; each ended as designed.

| Feature | Test | Result |
|---|---|---|
| MPU: RAM never executed | `mpu test ramexec` | MemManage fault, crash wipe, reset; the fault record names the address |
| MPU: NULL pointer write from the (unprivileged) main loop | `mpu test nullwrite` | MemManage fault, crash wipe, reset |
| Privilege split: main loop reads kernel RAM | `mpu test kernelram` | MemManage fault at 0x20000000, crash wipe, reset |
| Privilege split: main loop reads the kernel part of SRAM2 (vault key) | `mpu test secret`, and the old console `vault` code that read the key directly | MemManage fault, crash wipe, reset |
| Privilege split: main loop reads the flash controller | `mpu test flashreg` | MemManage fault at the FLASH status register, crash wipe, reset |
| Privilege split: kernel call with a buffer in kernel RAM, or one that runs from application into kernel RAM | `mpu test badptr`, `mpu test badrange` | call refused before it runs (SVCall, vector 11), crash wipe, reset |
| Sandbox: read the main loop's RAM outside the arena | `mpu test sandbox appram` | MemManage fault, crash wipe, reset |
| Sandbox for link frames: read SRAM2 | `mpu test sandbox secret` | MemManage fault at 0x20020000 (data access violation), crash wipe, reset |
| Sandbox: touch a peripheral | `mpu test sandbox periph` | MemManage fault at the USART register, crash wipe, reset |
| Sandbox: supervisor call from the wrong place (or any kernel call) | `mpu test sandbox svc` | treated as an attack: crash wipe, reset |
| Sandbox: normal work | `mpu test sandbox`, and every link frame of the board e2e suite (1892 frames) | results correct |
| Sandbox: smart-card data (`CCID=ON`) | `firmware/tools/ccid_raw.py`: GET DATA, GENERATE, PUT DATA and GENERAL AUTHENTICATE, well-formed and malformed | malformed data answered 6A80 / 6A81, a signature verified against the card's certificate |
| Approvals the kernel sees: the main loop deletes or changes an entry, moves the clock a day, enters the update mode without a B4 hold, or deletes with an armed screen but no hold | `kc test` (`hw_checks.py kconfirm`) | 6 of 6 refused, each by the kernel |
| Approvals the kernel sees: the main loop turns B4's input into a pull-down | `kc test` | refused: the configuration is locked (GPIO LCKR) until reset |
| Approvals the kernel sees: settings → update with a click, then with a hold | `hw_checks.py update` | a click stays on the settings; the hold asks the PIN, the update mode, the flashed image read back identical, the vault kept |
| Supply monitor | `pvd test` (simulated drop below 2.9 V) | vault locked, decrypted data wiped |
| Tamper: RTC calendar overflow | `tamp test rtc` | hardware erased the backup registers and SRAM2; the canaries are gone after the reset, the record names the source |
| Tamper: external input (simulated; the Nucleo has no free tamper pin) | `tamp test ext` starts the same hardware erase and response | same erase and record |
| Wrong PIN three times | e2e and `vault` tests | all vault pages erased, page by page |
