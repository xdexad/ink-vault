# InkVault documentation index — which document for which task

Target: **NUCLEO-C5A3ZG** (STM32C5A3ZGT6, Cortex-M33, 144 MHz, 1 MB flash, 256 KB RAM, LQFP144)
+ **WeAct Studio 2.9" e-paper** (296×128, SSD1680, 4-wire SPI, write-only).
Per-file descriptions: [FILES.md](FILES.md).

## How to read these docs

- PDFs are the official reference. Next to most PDFs is a searchable copy:
  - `<name>_md/` — ST's own Markdown export (one file per chapter/section, `index.md` is the TOC). Prefer this.
  - `<name>.txt` — `pdftotext -layout` output, for PDFs ST does not ship as Markdown.
  - `<name>_png/` — page images, for scanned/graphic PDFs (schematics, panel spec).
- ST warns that Markdown may differ from the PDF in tables/images; check the PDF when a register table looks broken.
- Search first, read second: `grep -ril "SAES_CR" datasheets/mcu/rm0522_stm32c5_reference_manual_md/`.
- Abbreviations below: **RM** = `mcu/rm0522_stm32c5_reference_manual_md/`, **ES** = `mcu/es0677_stm32c5a3_errata_md/`,
  **DS** = `mcu/ds_stm32c5axxx_datasheet_md/`, **UM** = `board/um3616_nucleo_c5a3zg_user_manual.txt`.

## Hard rule

**Never write option bytes and never set RDP (especially Level 2) on the dev board.** RDP Level 2 is irreversible.
RDP/option bytes are described in RM ch. 6 (FLASH) and ch. 3 (System security) — read only.

## By task

| Task | Primary | Also read |
|---|---|---|
| Pinout, alternate functions (which AF gives SPI1 on PA5/PA7, etc.) | DS `STM32C5xx-DB-DS_alternate_functions.md`, `STM32C5xx_DB_DS_Pin_description.md` | RM ch. 11 GPIO |
| What is wired where on the Nucleo (LEDs, button, VCP, LSE, USB, Arduino/morpho headers, solder bridges) | UM (sections 7.x: LEDs, buttons, VCP = USART2 PA2/PA3, LSE X2, Arduino table) | `board/mb2310_…_schematic_revB02.pdf` + `_png/` |
| Clock tree, PLL, HSE/HSI/LSE, peripheral clocks | RM ch. 9 RCC | `appnotes/an6363_clock_calibration.txt`, `appnotes/an6274_…_md/` |
| Power modes, Standby, PVD (low-voltage detect → clear screen) | RM ch. 8 PWR | `appnotes/an4899_gpio_lowpower.txt`, `appnotes/an4718_vbat_design_md/` |
| E-paper driver (SPI commands, init, LUT, full/partial refresh, BUSY) | `display/weact_epaper_module/Doc/SSD1680_Datasheet.txt` | panel spec `Doc/2.9 Inch Black&Write/YRD0290BBS800F6HP-M7_png/`, reference driver `….c/.h` (STM32F1 SPL, bit-banged SPI), `Example/EpaperModuleTest_RaspberryPi/epaper/epaper.c` |
| Display module electrical (LDO, connector, BS pin) | `display/weact_epaper_module/Hardware/WeAct-EpaperModule-2.13_2.9 SchDoc.pdf` | `Doc/ME6231A33M3G_Datasheet.PDF` |
| SPI peripheral | RM ch. 45 SPI | `appnotes/an5543_spi_guidelines.txt`, DS `DS_TM32C5_Elec_Charac_SPI_characteristics.md`, ES `SPI2S3_ES_3-…` |
| DMA for SPI framebuffer transfers | RM ch. 14 LPDMA | `appnotes/an6457_lpdma.txt` |
| UART debug console / button emulation over ST-LINK VCP | RM ch. 43 USART | UM section "Virtual COM port", ES `Function_ES_UART-USART.md` |
| Buttons / GPIO / EXTI | RM ch. 11 GPIO, ch. 16 EXTI | `appnotes/an4899_gpio_lowpower.txt` |
| **Vault key wrapping with DHUK** | RM ch. 28 SAES | RM ch. 3 System security; ES `TINY-AES3_ES_1-…SAES_KEYRx`, `Function_ES_SAES.md`; `security/an5156_…_md/` |
| Bulk AES (encrypt vault records) | RM ch. 27 AES (+ ch. 28 SAES) | `security/an5156_…_md/` |
| **TOTP: HMAC-SHA1** | RM ch. 29 HASH | `standards/rfc6238_totp.txt` (TOTP, test vectors in Appendix B), `standards/rfc4226_hotp.txt` (HOTP, dynamic truncation §5.3, test vectors Appendix D) |
| **Password generation: TRNG** | RM ch. 26 RNG | `security/an4230_rng_nist_validation.txt`; ES `RNG1_ES_2-…seed-errors`, `Function_ES_RNG.md` |
| **RTC for TOTP** (must use LSE 32.768 kHz, not LSI) | RM ch. 39 RTC | `appnotes/an4759_rtc_tamp.txt`; ES `RTC3_ES_14-…shadow-registers`, `RTC2_ES_5-…`, **`Die482_ES_24-LSE…disturbed-by-transitions-on-PC13`** (PC13 = Nucleo user button!), `Die482_ES_55-LSE-low-drive-mode` |
| Anti-tamper, backup registers, secret erase | RM ch. 40 TAMP | `appnotes/an4759_rtc_tamp.txt`, `security/tn1489_physical_attacks_bulletin.txt` |
| Vault storage in internal flash (erase/program, ECC, write protection, HDP) | RM ch. 6 FLASH | `appnotes/an5342_ecc_md/` |
| MPU, privileged/unprivileged split (vault vs UI/USB) | `mcu/pm0264_cortex_m33_programming_manual.txt` | `appnotes/an4838_mpu_md/` (see `AN4838_CM33-…`) |
| Fault handling, NVIC, SysTick, core registers | `mcu/pm0264_…txt` | RM ch. 15 NVIC |
| USB device (HID keyboard, CDC companion tool) | RM ch. 47 USB | ES `USB1_ES_7-…`, `Function_ES_USB.md`; `appnotes/an4879_usb_hw_guidelines.txt`; `standards/hid_class_spec_1_11.txt` (report descriptors, boot keyboard: App. B, F.3); `standards/hid_usage_tables_1_7.txt` (key codes: ch. 10 "Keyboard/Keypad Page (0x07)") |
| Firmware update over USB (system bootloader DFU) | `appnotes/an2606_system_bootloader.txt` (STM32C5 section) | `appnotes/an3156_usb_dfu_bootloader.txt`, RM ch. 4 Boot modes |
| FIDO2 / ECDSA with key never in clear (stretch goal) | RM ch. 30 PKA, ch. 25 CCB | `security/an6205_pka_key_wrapping_ccb.txt` |
| Threat model / security claims | `security/sg0062_stm32c5_security_guidance_sesip3.txt` | `security/an5156_…_md/`, `security/tn1489_…`, `security/sb0023_eucleak_statement.txt`, RM ch. 51 |
| Porting examples written for STM32H5 | `appnotes/an6308_migrating_h5_to_c5_md/` | — |
| Cache / performance | RM ch. 7 ICACHE | `appnotes/an5212_cache.txt` |
| Battery voltage measurement | RM ch. 21 ADC | `appnotes/an2834_adc_accuracy.txt` |
| Timers (PWM, delays, LPTIM wakeups) | RM ch. 31–36 | `appnotes/an4013_timers.txt` |
| Own PCB later (power, decoupling, USB, ESD, EMC) | `appnotes/an6274_stm32c5_hw_getting_started_md/` | `appnotes/an4879_…`, `an5612_esd_protection_md/`, `an1709_emc_design.txt`, `an4718_vbat_design_md/`, DS package `1A_LQFP144_…` |
| Silicon bugs before debugging something "impossible" | ES `index.md` / `ES_Summary.md` | — |
| Debug, SWD, device ID / UID | RM ch. 49 DBG, ch. 50 Device electronic signature | — |

## Not in this folder (get elsewhere)

- **HAL2 / STM32CubeC5 drivers** — generated into the project by STM32CubeMX2; read the headers there. Source: github.com/STMicroelectronics/STM32CubeC5.
- **CMSIS-Toolbox (`cbuild`, `csolution`)** docs — the CubeMX2 project (`firmware/inkvault.ioc2`) generates a csolution project.
