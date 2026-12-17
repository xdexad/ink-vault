# From development board to a final device

InkVault runs on a NUCLEO-C5A3ZG development board. The board is deliberately left **open**: it can be
flashed and debugged over SWD, it has a test console, and none of the chip's permanent protections are set.
[SECURITY.md](SECURITY.md) §8 lists what that leaves exposed. This document collects what a final device
would change, and why. It is a set of design notes, not a procedure: it contains no command that changes
option bytes, and nothing in this repository sets them.

> **Rule for every tool in this repository:** the build, flash and test scripts write only the application
> flash. They never change option bytes, readout protection (RDP), write protection, hide protection, the boot
> configuration or the one-time-programmable (OTP) area. RDP level 2 is **irreversible** unless an unlock key
> was provisioned beforehand (section 2). It is set **manually by the owner of a final device**, with ST's own
> tools, after everything else below is finished and tested, never by a script from this project.

Sources: RM0522 (STM32C5 reference manual) chapter 3 "System security" and chapter 6 "Embedded flash memory",
the STM32C5 datasheet, the NUCLEO-C5A3ZG user manual, and [SECURITY.md](SECURITY.md) §6–8.

## 1. What the prototype leaves open

| Gap on the development board | Effect | Closed by |
|---|---|---|
| No readout protection | a debugger can read the flash and run its own code, which can use the device key (DHUK) to try all PINs without the attempt counter | RDP (section 2) |
| Firmware area writable from SWD, the ROM bootloader and the firmware itself | modified firmware could capture the PIN at the next unlock | RDP, write protection, boot lock (sections 2–4) |
| Development console on the ST-LINK serial port and a second USB serial port | can press buttons and enter a PIN; host malware could unlock and approve | the demo build, then a production build (section 5) |
| The InkVault bootloader (signed updates, since 1.3.0) sits in writable flash; ST's ROM bootloader can be started with BOOT0 | someone with the board in hand can replace the bootloader and its keys, or write any image through the ROM bootloader | WRP over the bootloader pages, RDP, boot lock (sections 3, 4) |
| No enclosure switch, no backup battery | tamper detection covers only internal sources; the clock is lost on power loss | sections 6 and 7 |
| One USB cable from an untrusted computer for power and data | the computer sees the supply current | section 8 |
| The trusted path (screen, buttons, approvals) is unprivileged application code, like the USB stack | a bug in the USB or link code cannot read the vault key, but could show a false screen or approve on its own | section 10 |

## 2. Readout protection (RDP) and the product life cycle

RM0522 §3.7 describes the STM32C5 life cycle (device manufacturing → vendor manufacturing → production, with
"user provisioning" for development and "field return / decommissioning" at the end). In production "all
security functions of the platform are enabled, the debugging/testing features are restricted/disabled, and
unique boot entry to immutable code is enforced". The state is held in the `RDP_LEVEL` option byte
(RM0522 §6.5.7, table 35):

| Level | Debug | Boot | Notes |
|---|---|---|---|
| L0 (open) | full | user flash or the ROM bootloader | how the prototype runs; the unlock and boundary-scan keys can be provisioned only here |
| L2 with boundary scan | none (boundary scan under reset only) | user flash only | option bytes mostly frozen; can still progress to L2 |
| L2 (closed) | none | user flash only | option bytes mostly frozen |

The STM32C5 has no intermediate level: the step from L0 goes straight to a closed level.

**Going back.** A regression from L2 (or L2 with boundary scan) to L0 is possible **only if an OEM unlock key
was provisioned at L0 beforehand** (RM0522 §3.7.1, table 10). The regression erases the user flash, all SRAM
and the device secrets; the OTP area is kept. **Without that key, L2 is permanent**: the chip can never be
debugged or reprogrammed through SWD again. This is why no tool in this repository touches RDP, and why the
only development board must stay at L0.

**What RDP gives InkVault.**

- The SWD path in SECURITY.md §8 closes. Every PIN guess then has to go through the firmware and its attempt
  counter, and the counter erases the vault after three wrong PINs. The vault key stays bound to the chip's
  hardware key (DHUK), so a copy of the flash remains useless elsewhere.
- Option bytes that matter (write protection, boot address, boot lock) can no longer be changed.
- A provisioned OEM unlock key does not help an attacker read the vault: the regression erases the flash and
  the device secrets first.

**What it costs.**

- At L2 the chip boots only from user flash, so the ROM bootloader (and with it the current USB update path,
  section 5) is no longer reachable.
- The development tools stop working on that device: SWD flashing, `swd_buttons.py`, frame-buffer capture over
  the debugger.
- Never keep secrets in the OTP area: it survives a regression to L0 and is then readable (RM0522 §3.7.1).
  InkVault stores nothing there, and its memory protection unit makes the area read-only at run time.

## 3. Write protection (WRP) and hide protection (HDP)

The flash of the STM32C5A3 has two banks. InkVault uses them as follows (`app/storage/nvm.h`, `app/mpu.h`):

| Area | Address | Contents |
|---|---|---|
| Bank 1 | `0x0800 0000` – `0x0807 FFFF` | firmware |
| Bank 2 | `0x0808 0000` – `0x080F FFFF`, 64 pages of 8 KB | the vault log: encrypted entries, the wrapped vault key, settings, history, pair keys |

**Write protection** (RM0522 §3.3.2, §6.5.5) is an option-byte mask that makes groups of pages (two 8 KB pages
per bit on this part) impossible to program or erase. Protected pages can be released again only at RDP L0, so
at L2 the protection is permanent. For InkVault:

- **Firmware (bank 1):** protecting the bootloader (section 4: WRP group 0, never the version floor page) stops a
  firmware bug, a stray write or an update path from replacing the code that checks signatures. The application
  slot cannot be protected: the bootloader rewrites it at every update. At run time the memory protection unit
  already keeps bank 1 read-only for the firmware itself.
- **Vault (bank 2):** the vault is a log that is written and erased all the time, so its pages must stay
  writable. RM0522 says a **bank erase aborts if the bank contains a write-protected or hide-protected page**;
  the wipe after three wrong PINs therefore never uses a bank erase. It erases the vault pages one by one, checks
  each page reads back erased, and goes on to the next page when one fails, so a protected (or faulty) page
  cannot leave the pages after it intact. Still, no WRP or HDP page should be placed in the vault pages.
- The optional flash data area (`EDATA`) can be protected by neither WRP nor HDP (RM0522 §6.5.6). InkVault does
  not use it; a final device should not put secrets there either.

**Hide protection** (RM0522 §3.2.1, §6.5.1) defines one area per bank, in 8 KB pages, that becomes completely
inaccessible (no read, write, fetch or erase) once the hide protection level (HDPL) has been raised to 2, until
the next reset. HDPL only goes up; a reset brings it back. The area is set in option bytes, changeable at HDPL
0 or 1 only. A final device would use it for a first boot stage and its verification key (section 4): the stage
runs, checks the application, raises HDPL and jumps, after which neither the application nor an attacker who
takes it over can read or modify that stage.

**Caution for the vault key.** RM0522 §3.4.1 states that the derived hardware key (DHUK) depends on the HDPL
at which it is used. InkVault's PIN key is made with the DHUK. If a final device introduces a boot stage that
raises the HDPL before the application runs, the application's DHUK changes and an existing vault no longer
opens: plan such a change with a backup and a restore. The device fingerprint on the lock and about screens comes
from the same key and changes with it, so owners would need to note the new one; the device proof key
(link v7) changes as well, so every paired computer would report "device check failed" until it is paired again.

## 4. Boot configuration and secure boot

The boot address (`BOOTADD`) and the `BOOT_LOCK` option byte decide where the chip starts; with `BOOT_LOCK` set
the boot configuration (including bank swapping) can no longer be changed (RM0522 §6.4.8). At RDP L2 the chip
always starts at `BOOTADD` in user flash (RM0522 chapter 4, table 13).

The sections of RM0522 used here describe building blocks (boot address, boot lock, hide protection, the HDPL
counter), not a finished signature check of the application. A final InkVault would build one from them:

1. A small, immutable first stage at the boot address, in a write-protected and hide-protected area.
2. It verifies a signature over the application image with the chip's own engines (SHA-256 on the HASH
   peripheral, ECDSA P-256 on the PKA, both already used by the firmware), and refuses an image with a lower
   version than the one installed (no downgrade).
3. It raises the HDPL, which hides itself and its key, and starts the application.

Since 1.3.0 InkVault has steps 1 and 2 without the option bytes. A first stage at `0x0800 0000`
(`firmware/bootloader/`: a 24 KB code area, under 16 KB used, and an 8 KB version-floor page) checks the signed manifest and the image
hash on the HASH and PKA engines at every start.
It is also the only USB update path, and it refuses unsigned, foreign and (in the release bootloader) older
images ([firmware/UPDATE_FORMAT.md](../firmware/UPDATE_FORMAT.md)).

What a final device adds:

- WRP over **group 0 only** (pages 0 and 1, `0x0800 0000` – `0x0800 3FFF`), so the bootloader becomes immutable.
  On the STM32C5A3 one WRP bit covers two pages (RM0522 §6.5.5, table 29), and the bootloader's last page
  (page 3, the version floor) shares group 1 with page 2. The floor page must stay writable: the release
  bootloader records every newer version there *after* it has erased the manifest, so with page 3 protected every
  update would stop with "version floor write failed" and leave the device in update mode for good. The
  bootloader code is under 16 KB and fits in group 0 (`firmware/tools/build_matrix.sh` prints its size against
  that limit); page 2 stays empty, and the bootloader never runs code from it;
- `BOOTADD` at `0x0800 0000` with `BOOT_LOCK`, so BOOT0 can no longer start the ROM bootloader;
- RDP.

It deliberately does not raise the HDPL: the vault key, the device fingerprint and the device proof key come from the DHUK, which
depends on the HDPL (section 3). A device that adds HDP for the bootloader has to move its vault with a backup
and a restore.

## 5. Consoles and firmware updates

**Development console.** Development builds have a test console on the ST-LINK serial port (USART2) and a
second USB serial port, with commands that press buttons, enter a PIN and type entries. The demo build
(`DEMO=1`, see [BUILD.md](BUILD.md)) already removes the USB console and every development command; the ST-LINK
serial port keeps only diagnostics, and no command there reads, types or changes a secret without a B4 hold. A
final device goes one step further:

- start from the demo build (`INKVAULT_USB_CONSOLE=0`, `INKVAULT_DEV_COMMANDS=0`);
- remove the UART console as well, or leave its pins unconnected: a final board has no ST-LINK;
- check that the build stamp shown by `info` has no `-dirty` suffix before the image is signed;
- replace the test USB id. The firmware uses the pid.codes test product id `1209:0001` (`app/usb/usb_desc.h`),
  which is for development only.

**Firmware update.** Since 1.3.0 the USB update goes through the InkVault bootloader, which takes only images
signed with a key it trusts. There are two ways in:

- settings → update on the device, after the PIN;
- the link command behind "UPDATE FIRMWARE?", after a hold of B4.

Both erase the RAM in hardware before the restart (the settings path locks the vault first). The release
bootloader trusts only the release key, takes no development image and no version lower than the installed one.
ST's ROM bootloader is no longer reachable from the firmware of a release build: only development builds have
`dfu rom`, and BOOT0 needs the board in hand. A final device:

- keeps the signing key offline;
- protects the bootloader code with WRP (group 0, section 4) and locks the boot address, so the trusted keys
  cannot be swapped;
- or builds with `INKVAULT_DFU_ENTRY=0` and is never updated in the field.

**Bootloader update.** Since 1.5 the firmware can replace the bootloader itself (link command behind **NEW
BOOTLOADER?**, a B4 hold seen by the kernel; [UPDATE_FORMAT.md](../firmware/UPDATE_FORMAT.md)). The installed
bootloader's trust rules apply to its successor: a release bootloader takes only a newer release bootloader
signed with the release key. Once WRP protects group 0 the update is refused, as it should be: on a final device
the bootloader is fixed for life, and its keys with it.

The vault in bank 2 survives an application update, as it does today.

## 6. Tamper detection and an enclosure switch

The firmware already uses the chip's tamper block (`app/tamp.c`, SECURITY.md §6.5). Three internal sources are
enabled in confirmed mode: HSE clock failure, RTC calendar overflow, and faults of the cryptographic
peripherals (SAES, AES, PKA, RNG). A detection makes the hardware erase the device secrets at once: the backup
registers, SRAM2 (which holds the vault key, the USB drive's file cache and every buffer with decrypted data), the instruction cache and the state of the
crypto engines. The firmware then wipes the rest of SRAM and restarts. All of this is runtime configuration in
the RTC domain; no option byte is involved.

What a final device adds:

- **An enclosure switch on a tamper input.** The STM32C5 has three external tamper inputs, mapped to five
  pins: `TAMP_IN1` on PC13, `TAMP_IN2` on PC1 or PA0, `TAMP_IN3` on PA1 or PA2 (datasheet pin table). On the
  Nucleo none is free: PA0 is button B4 (and the wake-up pin), PA2 is the console TX, PC13 is avoided because
  its transitions disturb the 32 kHz crystal (errata ES0677 `Die482_ES_24`), and PA1 / PC1 are connected to the
  Ethernet PHY through solder bridges. A final board routes one of these pins to a switch that opens with the
  case. The firmware can already raise the same hardware erase by software (`tamp test ext` simulates the
  switch), so connecting a real input is mostly a matter of configuring that pin.
- **What the erase covers.** A tamper event erases what is in RAM and the backup registers: an unlocked vault
  is locked and its key is gone. The encrypted vault in flash remains and still opens with the PIN after a
  restart. A device that should also destroy the stored vault when its case is opened needs the firmware to
  erase bank 2 on that event, with enough supply to finish, and the owner needs a backup.
- **Further internal sources worth evaluating** (RM0522 table 5): backup-domain voltage monitoring and
  temperature monitoring, both of which work on the backup battery alone (section 7); JTAG/SWD access, which is
  off on the prototype because the board is flashed over SWD; the independent watchdog and system-fault
  sources. The 32 kHz crystal monitor stays off as long as PC13 can toggle (see above); on a board where PC13
  stays static it can be reconsidered after testing.

## 7. A backup battery for the clock

2FA codes depend on the real-time clock. The Nucleo has no backup battery: the clock survives resets and
Standby, but not a power loss, after which the desktop app has to set it again (see
[HARDWARE.md](HARDWARE.md)). A final device powers the chip's `VBAT` pin from a coin cell or a super-capacitor
(ST application note AN4718 covers the circuit; on the Nucleo, `VBAT` is pin 33 of the ST morpho connector
CN7). Besides the clock, `VBAT` keeps the backup registers and lets tamper detection, including an enclosure
switch, keep working while the device is unplugged.

The 32.768 kHz crystal must keep the drive strength the errata requires (HIGH; see the clock row in
[HARDWARE.md](HARDWARE.md)). A clock that runs on for months also drifts; the app corrects it on connect, and
changes beyond a small allowance need the owner's confirmation (SECURITY.md §10).

## 8. USB

The device gets its power and its only data connection from the computer, which InkVault treats as untrusted.

- **Only the functions it needs.** A final build enumerates the keyboard, the link and the drive (and the smart
  card where wanted); no console port (section 5).
- **Data lines.** The firmware treats every byte from USB as hostile input (the link parser and the smart-card
  parser are fuzzed, SECURITY.md §12). Electrically, a final board adds ESD protection on D+, D− and VBUS.
- **Isolation.** The computer supplies the current the chip draws, so a hostile host or charger can measure it
  (power analysis, SECURITY.md §7 point 10) and can disturb the supply. A final device can separate the two: a
  USB isolator, or a local regulator with filtering behind a battery or a large reserve capacitor, so that the
  USB connection carries data and as little information about the chip's supply as possible. This raises the
  bar against measurement from the cable; it does not change anything about keystrokes, which the computer
  sees in any case (SECURITY.md §7 point 1).

## 9. Supply and the voltage detector

The firmware already watches the supply with the programmable voltage detector (`app/pvd.c`): below about
2.93 V it locks within one main-loop pass, wipes the vault key and every decrypted value, stops typing and
writes nothing to flash at low voltage. Notes for a final board:

- **The e-paper current spike.** The panel draws a current spike on every refresh, and on the Nucleo
  hot-plugging it trips the over-current protection. A final board gives the panel proper bulk capacitance and
  inrush limiting, and the panel is never hot-plugged.
- **Hold-up time.** An e-paper keeps its picture without power, so a 2FA code or an open password can stay on
  the panel after an unplug (SECURITY.md §7 point 9). A reserve capacitor sized for one fast black/white refresh
  (about 1.6 s) would let the lock screen replace it before the supply collapses.
- **Glitches.** A drop shorter than the detector's reaction time is not caught; fault injection is outside what
  the prototype defends against (SECURITY.md §7 point 10).
- Watchdog and reset behaviour (for example a hardware-started independent watchdog) are also option bytes; like
  every option byte, they are set by the owner of a final device, not by this repository.

## 10. Privileged and unprivileged code

The firmware is split into a privileged kernel and an unprivileged application (`app/kernel.h`), following the
partitioning RM0522 §3.2.2 describes:

- **privileged (kernel):** the vault (`app/vault/`), the crypto driver (`app/crypto/`), flash access
  (`app/storage/`), backup, TOTP secrets, the link session and pairing keys, the smart-card key store and PIV
  applet, the clock, tamper, fault, supply and power handling, the MPU, the sandbox, the e-paper driver with its
  SPI, DMA channel and control pins, the button and LED pins, and every interrupt handler;
- **unprivileged (application):** the main loop with the USB stack (its interrupt is only acknowledged by the
  kernel and handled in the loop), the link protocol, the console, the user interface, which draws the frames, and
  the refresh policy;
- **inside the application, the sandbox:** the parsers of computer data (`app/sandbox.c`: every link frame,
  the field list of an entry change in `app/link/put_scan.c`, the BER-TLV data of the smart-card commands in
  `app/ccid/piv_scan.c`) run in a 4 KB arena that is the only RAM they can reach.

The MPU (`app/mpu.c`, all 8 regions) gives unprivileged code the firmware image, the OTP area read-only, its
own RAM and two peripheral windows: APB1 with TIM1 (the cycle counter and the console UART) and APB2 from
0x40013400 (USB). SPI1 (0x40013000, the e-paper) and all GPIO ports are outside both windows; the kernel's RAM in
SRAM1 and SRAM2, the vault flash, the crypto engines, the flash, DMA, RCC, PWR and TAMP registers stay
privileged-only. The application reads the buttons and sets the two LEDs through kernel calls (`app/kio.h`). The application
calls the kernel through the numbered list in `app/kapi.h`; the kernel checks every pointer argument with the
TT instruction and the entry ids, and a failed check ends in the crash wipe. `firmware/tools/check_kapi.py`
runs after every build and fails it if application code uses a kernel symbol outside that list.

**Approvals the kernel sees itself** (`app/kconfirm.c`). The approval screens are drawn by the application, but
the kernel no longer takes the application's word that the owner agreed. It samples B4 from the SysTick interrupt
(1 kHz) and, at start-up, locks the configuration of the four button inputs and their drive pins with the GPIO
lock register (LCKR: until the next reset, nothing persistent), so unprivileged code cannot turn a pin into a
fake press; the drive pin's level is checked on every sample. When the application shows an approval screen it
arms the kernel with the operation and the value it binds to (the entry id, the clock value shown). A B4 hold of
0.5 s that starts after arming grants exactly that operation, once, for three minutes. These kernel functions
refuse an application call without that grant:

| Kernel function | Operation |
|---|---|
| `boot_enter_dfu` | USB update mode (settings → hold UPDATE, or UPDATE FIRMWARE? from the computer) |
| `rtc_clock_set_app` | a clock change beyond 300 s in total since start-up or the last confirmed change; only the value shown on SET CLOCK? (plus the time since, 2 s slack) |
| `link_secure_poll` | storing a newly paired computer |
| `vlog_delete` | deleting an entry (that entry) |
| `entry_write`, `entry_update` | changing an existing entry (that entry); new entries, pinning and staging a new password are free |
| `backup_restore_record` | the records of a restore after RESTORE ALL? |
| `piv_resume`, `piv_generate_now`, `piv_pin_reset` | smart-card signature or key agreement, new key, certificate, PIN / PUK change, PIN unblock and reset; bound to the operation and the slot |
| `vault_save_settings2` | storing settings that protect less: a later auto-lock or none, the USB-loss lock off (the values shown) |

`kc test` (development console) runs these calls from the application without a hold and checks that each is
refused; `host/e2e/hw_checks.py kconfirm` runs it on the board,
`firmware/tests/host/test_kconfirm.c` tests the logic on the PC. The development console's emulated buttons and
a debugger (`firmware/tools/swd_buttons.py`) count as presses: both already control the device.

**The kernel's own words on the panel** (`app/kband.c`, `app/kconfirm_text.c`). The e-paper driver
(`app/epd_ssd1680.c`) is part of the kernel: the application hands it two frame planes (checked to lie in
application RAM), the refresh kind and one of the driver's two fixed partial waveforms, and nothing else; it can
reach neither SPI1 nor the D/C, CS, RES and BUSY pins. Just before the panel's Master Activation command the kernel
checks whether a confirmation is armed. If one is, it writes its own band into the top 34 rows of the panel RAM: white text on black,
two lines it builds itself from the operation and the value it binds to (DELETE + the entry title read from the
vault, SET CLOCK + the date and time, WEAKER SETTINGS + the auto-lock and USB-lock values, UPDATE FIRMWARE, ...).
Every refresh while it stays armed carries the band; the next refresh after it ends takes it away again (in display
mode 2 the band is written as the old image, so the changed pixels are driven back). The kernel counts a B4 hold
only once the refresh that carried the band has finished (the panel's BUSY line low again), so the owner has seen
the kernel's text before the hold starts. `hw_checks.py band` checks this on the board, including the settings
confirmation; `test_kconfirm.c` the timing rule. The band is written after the application's planes, so even
hostile application code cannot hide or change it while a confirmation is armed (it can draw a band-like picture
when nothing is armed, which allows nothing). `hw_checks.py isolation` checks on the board that a write to SPI1 or
to the D/C pin from the application ends in the fault trap, and that a refresh with a frame in kernel RAM is a
rejected kernel call.

What is left for a final device:

- while the vault is unlocked the application reads entries by design (it shows, types and sends them);
- the application decides when to ask for USB firmware-update mode (section 5 removes that mode or signs it).

## 11. Order of the steps

For whoever builds a final device, the order matters because the last steps cannot be undone:

1. Final hardware: tamper input, `VBAT` supply, USB protection, panel supply (sections 6–9).
2. Production firmware: no consoles, own USB id, update path decided, trusted path in the kernel (sections 5, 10).
3. Full test on the final hardware at RDP L0: `host/e2e/regress.sh`, the board tests, tamper and supply tests.
4. Option bytes, set by the owner with ST's tools: write protection of the firmware area, hide protection and
   the boot lock if a first stage is used, and, only if wanted, the OEM unlock key.
5. **Last, and only by the owner:** RDP level 2. Before this step, make and verify a backup of any vault that is
   already on the device.
