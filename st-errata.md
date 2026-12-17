# InkVault — our own errata for ST parts and tools

Anomalies we found on the **STM32C5A3ZGT6 (NUCLEO-C5A3ZG)**, its **HAL2 / LL drivers**, **STM32CubeMX2**,
the **ROM bootloader** and **STM32CubeProgrammer** that are **not described** (or not clearly described)
in ST's documentation (RM0522, ES0677, AN2606, HAL2 headers). Official silicon errata: ST's errata sheet
ES0677 (st.com) — check there first.

Every such anomaly gets an entry, one entry per issue; say honestly whether it is **confirmed** (reproduced, root cause clear), **suspected** (seen once
or cause unclear) or **by design** (later found documented — keep the entry, point to the document).

Versions in use: STM32C5A3ZGT6 rev Z (DEV_ID 0x45A), STM32CubeMX2 1.2.0, HAL2 drivers 2.1.0
(STM32CubeC5), STM32CubeProgrammer 2.23.0, Arm GNU Toolchain 12.2–14.3 (CubeMX2 toolchain file GCC 14.3.1;
also built with GCC 12.2 on ARM64 Linux), ST's OpenOCD fork with the `stm32c5x` target, ROM bootloader V3.0
(USB DFU).

## Entry format

```
## IV-ERR-NNN — short title
- Component / version:
- Status: confirmed | suspected | by design | fixed upstream
- Found: date, how (which test, which symptom)
- Description:
- Workaround in InkVault:
- Reported to ST: no / yes (link)
```

---

## IV-ERR-001 — HAL2 UART: `HAL_UART_SetConfig()` leaves the USART disabled
- Component / version: HAL2 2.1.0, `stm32c5xx_hal_uart.c`
- Status: suspected design choice, undocumented in the API description
- Found: 2026-11-22, UART console silent after the generated init.
- Description: after `mx_usart2_uart_init()` the USART has `UE = 0`; the HAL enables it only around its
  own transfers. Register-level use (interrupt RX ring buffer) sees a dead peripheral.
- Workaround: `console_init()` sets `UE | TE | RE` itself.
- Reported to ST: no

## IV-ERR-002 — HAL2 AES: `*_SetConfig()` resets the data-swapping setting
- Component / version: HAL2 2.1.0, `stm32c5xx_hal_aes.c` (AES and SAES instances)
- Status: confirmed
- Found: 2026-11-23, AES-256-GCM known-answer test failed; every 32-bit word of ciphertext and tag was
  byte-reversed.
- Description: `HAL_AES_SetDataSwapping(BYTE)` called **before** `HAL_AES_GCM_GMAC_SetConfig()` /
  `HAL_AES_ECB_SetConfig()` has no effect — the configuration call rewrites `CR.DATATYPE`. The header
  comments only say data must be swapped, not that the order of calls matters.
- Workaround: `app/crypto/crypto.c` sets swapping after the algorithm config and the key.
- Reported to ST: no

## IV-ERR-003 — CubeMX2: DMA channel for SPI1 TX generated with a hardware trigger (COMP1)
- Component / version: STM32CubeMX2 1.2.0, LPDMA1 CH0 for SPI1_TX
- Status: suspected (we do not know whether it was a default or a click in the UI)
- Found: 2026-11-23, review of the first generation: `HAL_LPDMA1_TRIGGER_COMP1_OUT`, single burst.
- Description: with that trigger every burst waits for COMP1, which the project does not use, so the
  transfer would never run.
- Workaround: Trigger set to none in CubeMX2 and the code regenerated; the e-paper driver also detects a set trigger
  (`LPDMA1_CH0->CTR2.TRIGPOL`) and falls back to blocking SPI.
- Reported to ST: no

## IV-ERR-004 — CubeMX2: CCB is mutually exclusive with HASH, SAES, RNG and PKA
- Component / version: STM32CubeMX2 1.2.0
- Status: by design (tool message), but not explained in RM0522 / AN6205
- Found: 2026-11-23, CubeMX2 configuration errors when enabling CCB with the other crypto blocks.
- Description: the CCB driver takes ownership of PKA + SAES + RNG, so CubeMX2 refuses the combination.
  A project that needs the blocks directly and the CCB later (FIDO2) cannot express that in CubeMX2.
- Workaround: CCB off; to be revisited for FIDO2.
- Reported to ST: no

## IV-ERR-005 — CubeMX2: no visible switch for the HAL FLASH program/erase features
- Component / version: STM32CubeMX2 1.2.0, `USE_HAL_FLASH_PROGRAM_BY_ADDR`, `USE_HAL_FLASH_ERASE_PAGE`
- Status: suspected (the option could not be found in the UI; it may exist somewhere)
- Found: 2026-11-23, while preparing the vault flash driver.
- Description: the generated `stm32c5xx_hal_conf.h` has the program/erase features at 0 and we could
  not find where to enable them (a "Flash" item exists but shows no such options).
- Workaround: `app/storage/nvm.c` uses the LL layer (register level).
- Reported to ST: no

## IV-ERR-006 — CubeMX2 template: 1 KB stack
- Component / version: STM32CubeMX2 1.2.0, `user_modifiable/Device/STM32C5A3ZGT6/stm32c5a3xg_flash.ld`
- Status: confirmed (value), judgement: too small for HAL2 crypto + printf
- Found: 2026-11-23, first crypto self-test: Cortex-M33 stack-limit fault (CFSR.STKOF) → HardFault →
  lockup.
- Description: `STACK_SIZE = 0x400` by default; a few HAL2 calls with local buffers and one
  `vsnprintf` exceed it.
- Workaround: `STACK_SIZE = 0x2000`. Note: the generated CMake does not relink when the .ld changes
  (delete the .elf).
- Reported to ST: no

## IV-ERR-007 — CubeMX2 USB init: EP0 IN buffer placed inside the buffer descriptor table
- Component / version: STM32CubeMX2 1.2.0, generated `mx_usb_drd_fs.c`
- Status: suspected (harmless for us)
- Found: 2026-11-23, code review: `HAL_PCD_PMAConfig(…, 0x80, HAL_PCD_SNG_BUF, 0x20)`.
- Description: the USB DRD buffer descriptor table occupies PMA 0x00–0x3F for 8 endpoints (8 bytes each);
  a buffer at 0x20 overlaps the descriptors of endpoints 4–7. Fine for a 1–3-endpoint example, wrong
  for composite devices.
- Workaround: our stack re-configures the PMA on every bus reset (buffers from 0x40).
- Reported to ST: no

## IV-ERR-008 — SWD cannot read some registers/areas the CPU can read
- Component / version: STM32CubeProgrammer 2.23.0 over STLINK-V3EC, HOTPLUG mode
- Status: suspected (may be access-attribute related)
- Found: 2026-11-23, while checking boot options.
- Description: `-r32 0x40022050` (FLASH_OPTSR_CUR) and `-r32 0x0BF80000` (system memory) fail with
  "failed to read", while firmware reads `FLASH->OPTSR_CUR` normally. `FLASH_ACR` at 0x40022000 is readable.
- Workaround: read the option status from firmware (`dfu` console command).
- Reported to ST: no

## IV-ERR-009 — ROM bootloader (USB DFU) entry/exit loses the RTC calendar
- Component / version: ROM bootloader USB DFU V3.0 (AN2606 STM32C5A3xx)
- Status: suspected (AN2606 says the bootloader resets RCC/PWR resources; the backup domain is not mentioned)
- Found: 2026-11-23, after `flash-usb` the RTC reported "not set".
- Workaround: `tools/build_flash.sh flash-usb` re-syncs the clock over the companion link.
- Reported to ST: no

## IV-ERR-010 — HAL2 AES (GCM): last partial 32-bit word processed with bytes past the buffer
- Component / version: HAL2 2.1.0, `stm32c5xx_hal_aes.c`, AES instance, GCM, byte swapping
- Status: confirmed
- Found: 2026-11-23, vault records of 22/23 bytes failed authentication while 20/52 bytes worked.
- Description: with a data length that is not a multiple of 4, `HAL_AES_Encrypt/Decrypt` read (and write)
  the final word in full, so up to 3 bytes after the end of the input/output buffers enter the
  computation (in our record layout: the tag bytes after the ciphertext). Encryption and decryption see
  different "padding" bytes and the GCM tag does not match. Lengths that are multiples of 4 work.
- Workaround: `crypto.c` copies the data into a work buffer zero-padded to 16 bytes; self-test
  "AES-256-GCM odd lengths 0..23" puts dirty bytes after the buffers. Also: with len = 0 the
  `HAL_AES_Encrypt/Decrypt` call is still required, otherwise `HAL_AES_GCM_GenerateAuthTAG` fails.
- Reported to ST: no

## IV-ERR-011 — RNG seed errors occur sporadically; HAL2 stays in error state until recovered
- Component / version: STM32C5A3 rev Z RNG (NIST candidate config, kernel clock CK48 = HSE 48 MHz),
  HAL2 2.1.0 `HAL_RNG_GenerateRandomNumber`
- Status: confirmed (behaviour); frequency observation
- Found: 2026-11-23, vault stress test: rare "crypto error" on record writes (nonce generation).
  `RNG_SR = 0x54` (SECS + SEIS set), HAL status `HAL_ERROR`; 11 seed errors in the first ~1.4 MB of
  random data after a boot, none in the next ~2.8 MB.
- Description: ES0677 RNG1_ES_2 mentions continuous seed errors under specific conditions; we see
  sporadic ones at room temperature on USB power. The HAL returns HAL_ERROR, disables the RNG and sets its
  state to ERROR; it does not run the recovery itself, so callers that only check for HAL_OK fail.
- Workaround: `crypto_random()` calls `HAL_RNG_RecoverSeedError()` and retries (4 attempts), counts
  errors (`stress` output). All 11 errors recovered; 2700 vault updates without a failure.
- Note: all 11 errors happened in the first run after a USB DFU flash (application started by the
  bootloader's "go", see IV-ERR-012); they may be a consequence of that state. Recovery stays in place.
- Reported to ST: no

## IV-ERR-012 — After the ROM bootloader's "go", the application inherits a dirty peripheral state
- Component / version: ROM bootloader USB DFU V3.0 (STM32C5A3), STM32CubeProgrammer `-g 0x08000000`
- Status: by design (AN2606: "peripheral registers used by the bootloader are not initialized to their
  default reset values before jumping to the user application"), consequences observed by us
- Found: 2026-11-23, first boot after `flash-usb` of firmware 0.6: the e-paper driver got three SPI
  errors in a row (SPI1 LPDMA transfers failing) and disabled the display; earlier, the 11 RNG seed
  errors of IV-ERR-011 all happened in the first run after a USB flash. A clean reset fixed both.
- Workaround: the application checks `FLASH_ACR.EMPTY` first thing; EMPTY = 1 while the application
  runs means it was started by "go", so it clears EMPTY and performs `NVIC_SystemReset()`
  (`boot_clear_empty()` in `app/boot_dfu.c`). Verified: `flash-usb` → clean boot, display and RNG OK.
- Reported to ST: no


## IV-ERR-013 — Unique device ID (UID_BASE 0x08FFF800): byte reads cause a precise bus fault
- Component / version: STM32C5A3ZGT6 rev Z silicon (device electronic signature area)
- Status: confirmed (not stated in RM0522 §50 "Device electronic signature", which only lists the registers)
- Found: 2026-11-29, smart-card board test: OpenSC reads the PIV CHUID, the firmware built the GUID with
  `memcpy(buf, (void *)UID_BASE, 12)` → HardFault, CFSR = 0x00008200 (PRECISERR + BFARVALID), BFAR = 0x08FFF800;
  the USB device dropped off the bus (host: "device not accepting address, error -32").
- Description: 32-bit word reads of the UID registers work (USB serial number code); the byte loads that the
  newlib `memcpy` emits for a 12-byte copy fault. Treat the whole signature area as word-access only.
- Workaround in InkVault: read `UID_BASE` through a `const volatile uint32_t *` (`app/ccid/piv_port_fw.c`,
  `app/usb/usb_desc.c`), never memcpy / byte pointers.
- Note (2026-12-09): RM0522 §6 (caution) requires the OTP / read-only / data areas to be non-cacheable
  through the MPU; an MPU region that leaves 0x08FFF800 cacheable makes even the 32-bit read fault at boot.
  InkVault's MPU now maps 0x08FFE000–0x08FFFFFF non-cacheable (`app/mpu.c`); the byte-read case was not
  retested under that mapping.
- Reported to ST: no

## IV-ERR-014 — TAMP internal tamper 6 ("unexpected debug activation") does not fire on SWD access at RDP 0
- Component / version: STM32C5A3ZGT6 rev Z silicon, TAMP; RM0522 rev 0.3 (table 401 "Unexpected debug
  activation", table 5 "JTAG/SWD access")
- Status: observed; probably by design (manuals of other STM32 families with the same TAMP describe this
  source as "JTAG/SWD access when RDP > 0"), not stated in RM0522
- Found: 2026-12-09, `tamp test debug` (ITAMP6E + ITAMP6IE set), then an OpenOCD SWD session reading flash
  (`init`, `mdw 0x08000000 2`) while the firmware ran: no ITAMP6F, no interrupt.
- Workaround: none needed; InkVault leaves ITAMP6 off on the development board (it is flashed over SWD).
  On a final device with RDP the source should be re-tested before relying on it.
- Reported to ST: no

## IV-ERR-015 — HAL2 PKA: `HAL_PKA_GetResultMontgomery` returns the parameter shortened and left-aligned
- Component / version: HAL2 PKA 2.0.1, `stm32c5xx_hal_pka.c` (`HAL_PKA_GetResultMontgomery`,
  `PKA_GetResultSize`); STM32C5A3ZGT6 rev Z
- Status: confirmed (P-384 point check); cause found by reading the HAL source. Not in ES0677 (silicon only).
- Found: 2026-12-17, smart-card P-384 keys: `HAL_PKA_ECC_SetConfigPointCheck` with the Montgomery parameter
  read through `HAL_PKA_GetResultMontgomery` refused every point, the curve generator included, so P-384
  key agreement failed; ECDSA P-384 (no Montgomery parameter needed) worked. P-256 is not affected.
- Description: the result length is found by scanning up to 520 bytes of PKA RAM for the last non-zero byte,
  and only that many bytes are copied, starting at the start of the caller's buffer. A parameter with leading
  zero bytes therefore comes out shifted, and a caller that passes it on at the modulus size gets the wrong
  value. A buffer shorter than 520 bytes may also be overrun if the PKA RAM after the result is not clear.
- Workaround in InkVault: `app/crypto/ecc_p384.c` mass-erases the PKA RAM, runs the Montgomery operation and
  reads exactly the modulus size (48 bytes) from `PKA->RAM[PKA_MONTGOMERY_PARAM_OUT_PARAMETER * 4]`
  (little-endian words) itself; `ccid selftest` checks G on the curve, a changed G off it and an ECDH pair.
- Reported to ST: no

## Not ST (kept here for reference)

- WeAct 2.9" B/W/R e-paper: the vendor's black/white partial-refresh LUT erases red pixels on the B/W/R
  panel — fixed with our own LUT (`EPD_LUT_KEEP`), see `docs/HARDWARE.md` (display).
- STM32CubeProgrammer `-coreReg` halts the core and leaves it halted (behaves as documented for a debugger,
  but surprising in HOTPLUG mode): read core registers only while the core is meant to stay halted.
