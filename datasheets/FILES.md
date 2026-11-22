# Files in `datasheets/`

One line per document. Task-oriented guide: [INDEX.md](INDEX.md).
Legend: `_md/` = ST Markdown export (preferred for search), `.txt` = pdftotext copy, `_png/` = page images.

## mcu/ — the microcontroller (STM32C5A3ZGT6)

| File | Pages | What it is |
|---|---|---|
| `rm0522_stm32c5_reference_manual.pdf` + `_md/` | 2572 | **Reference manual.** Every peripheral and register: RCC, PWR, GPIO, FLASH, SAES, AES, HASH, RNG, PKA, CCB, RTC, TAMP, SPI, USART, USB, DBG… One `_md` file per chapter (`RM0522_<n>_<name>.md`). The main source for writing drivers. |
| `ds_stm32c5axxx_datasheet.pdf` + `_md/` | 149 | **Datasheet** STM32C5Axxx. Features, pin description, alternate-function tables, electrical characteristics (incl. SPI timings), package drawings. |
| `es0677_stm32c5a3_errata.pdf` + `_md/` | 17 | **Errata** for STM32C5A3xG. Known silicon bugs and workarounds (SAES key registers, RNG seed errors, RTC shadow-register read, LSE disturbed by PC13, USB, SPI, …). |
| `pm0264_cortex_m33_programming_manual.pdf` + `.txt` | 239 | Arm Cortex-M33 programming manual: core registers, instruction set, exceptions/faults, NVIC, SysTick, **MPU**, TrustZone. |

## board/ — the NUCLEO-C5A3ZG board (MB2310)

| File | Pages | What it is |
|---|---|---|
| `um3616_nucleo_c5a3zg_user_manual.pdf` + `.txt` | 51 | **Board user manual.** Power options, STLINK-V3EC, LEDs (LD1 green = PA5/D13), user button (PC13), VCP (USART2 PA2/PA3), LSE crystal X2 (32.768 kHz, 20 ppm), HSE, USB Type-C, Arduino and morpho header pin tables, solder bridges. |
| `mb2310_nucleo_c5a3zg_schematic_revB02.pdf` + `.txt` + `_png/` | 20 | **Board schematic**, revision B02. The `.txt` is only useful for grepping net names; look at `_png/page-NN.png` for the actual circuit. |
| `db_nucleo144_data_brief.pdf` + `.txt` | 13 | Nucleo-144 family data brief (marketing overview, ordering codes). Rarely needed. |

## security/ — security background for the vault design

| File | Pages | What it is |
|---|---|---|
| `an5156_security_intro_stm32.pdf` + `_md/` | 64 | Introduction to STM32 security: threats, crypto concepts, RDP, HDP, secure boot, tamper, how STM32 features map to protections. |
| `sg0062_stm32c5_security_guidance_sesip3.pdf` + `.txt` | 23 | STM32C5 security guidance for SESIP level 3: how the chip must be configured for its certified security claims. Useful for the threat model. |
| `an6205_pka_key_wrapping_ccb.pdf` + `.txt` | 32 | PKA key wrapping with the Coupling and Chaining Bridge (CCB): ECDSA/RSA keys that never exist in clear. For the FIDO2 stretch goal. |
| `an4230_rng_nist_validation.pdf` + `.txt` | 34 | Validating the STM32 TRNG with the NIST statistical test suite. |
| `tn1489_physical_attacks_bulletin.pdf` + `.txt` | 3 | ST security bulletin on physical attacks (fault injection, side channel) on STM32 and STM32Cube firmware. |
| `sb0023_eucleak_statement.pdf` + `.txt` | 3 | ST statement on the EUCLEAK side-channel attack. |

## appnotes/ — application notes

| File | Pages | What it is |
|---|---|---|
| `an6274_stm32c5_hw_getting_started.pdf` + `_md/` | 30 | STM32C5 hardware design: power supply, decoupling, reset, clocks, boot pins, debug connector. Read before designing a custom PCB. |
| `an6308_migrating_h5_to_c5.pdf` + `_md/` | 51 | Differences between STM32H5 and STM32C5 (peripherals, memory, pins). Useful when porting H5 examples. Some files inside are named `AN5992_*` (ST's source naming), content is AN6308. |
| `an4759_rtc_tamp.pdf` + `.txt` | 62 | Using RTC and TAMP: calendar, alarms, wakeup, smooth calibration, tamper detection, backup registers. |
| `an6363_clock_calibration.pdf` + `.txt` | 27 | Clock requirements and calibration (HSI/LSI/LSE accuracy, trimming). Relevant for TOTP time accuracy. |
| `an4838_mpu.pdf` + `_md/` | 24 | Memory Protection Unit on STM32 (Cortex-M33 section included). |
| `an5543_spi_guidelines.pdf` + `.txt` | 24 | SPI best practices on STM32 (configuration, timing, DMA, pitfalls). |
| `an6457_lpdma.pdf` + `.txt` | 32 | Using LPDMA (the DMA on STM32C5). |
| `an4879_usb_hw_guidelines.pdf` + `.txt` | 30 | USB hardware and PCB guidelines for STM32. |
| `an3156_usb_dfu_bootloader.pdf` + `.txt` | 24 | USB DFU protocol of the ST system bootloader. |
| `an2606_system_bootloader.pdf` + `.txt` | 584 | System memory boot mode for all STM32 (find the STM32C5 section). |
| `an4899_gpio_lowpower.pdf` + `.txt` | 33 | GPIO hardware settings and low-power considerations. |
| `an4718_vbat_design.pdf` + `_md/` | 19 | Designing a VBAT/backup-domain supply (battery, supercap) for STM32L0/L1 and STM32C5. |
| `an5212_cache.pdf` + `.txt` | 25 | Using the instruction cache for performance and power. |
| `an5342_ecc.pdf` + `_md/` | 22 | ECC management for internal memories (flash/RAM errors). Relevant for storing the vault in flash. |
| `an2834_adc_accuracy.pdf` + `.txt` | 53 | Optimizing ADC accuracy (battery voltage measurement). |
| `an4013_timers.pdf` + `.txt` | 51 | Introduction to STM32 timers. |
| `an1709_emc_design.pdf` + `.txt` | 36 | EMC design guide for MCUs (PCB, firmware). |
| `an5612_esd_protection.pdf` + `_md/` | 34 | ESD protection of STM32 (connectors, USB, buttons). |

## display/weact_epaper_module/ — WeAct Studio e-paper module (pruned to the 2.9" B/W and B/W/R)

| Path | What it is |
|---|---|
| `readme.md` | WeAct repository readme (images of the modules). |
| `Doc/SSD1680_Datasheet.pdf` + `.txt` | **Display controller datasheet**: SPI protocol, command table, RAM, LUT/waveforms, BUSY behaviour, power-up sequence, timings. |
| `Doc/2.9 Inch Black&Write/YRD0290BBS800F6HP-M7.pdf` + `_png/` | Panel spec of the 2.9" black/white panel (296×128). The PDF is scanned, so there is no text copy; view the PNG pages. |
| `Doc/2.9 Inch Black&Write/YRD0290BBS800F6HP-M7.c/.h`, `Image.h` | WeAct reference driver for this panel: STM32F1 SPL, bit-banged SPI, init sequence, full/partial refresh. Converted from GB18030 to UTF-8. |
| `Doc/2.9 Inch Black&Write&Red/` | Same for the 3-colour (B/W/R) 2.9" variant (panel spec has a `.txt` copy). Only needed if the module is the red one. |
| `Doc/old/ZJY128296-029EAAMFGN.pdf` + `.txt` | Spec of an older 2.9" panel revision used in earlier WeAct modules. |
| `Doc/ME6231A33M3G_Datasheet.PDF` | 3.3 V LDO on the module. |
| `Doc/Wafer-125W-8P_Datasheet.pdf` | 8-pin FPC/connector on the module. |
| `Hardware/WeAct-EpaperModule-2.13_2.9 SchDoc.pdf` + `.txt` | Schematic of the 2.13"/2.9" module (header pinout, LDO, BS pin, booster circuit). |
| `Hardware/WeAct-EpaperModule SchDoc.pdf` | Older generic module schematic. |
| `Hardware/WeAct-EpaperModule-2.9 Board 3D.step`, `…Board Shape 外形.pdf` | 3D model and outline of the 2.9" module (for an enclosure). |
| `Example/EpaperModuleTest_RaspberryPi/` | Portable C example driver (`epaper/epaper.c/.h`, fonts, bitmap). Good reference for the command sequence. |
| `Example/EpaperModuleTest_Arduino_ESP32/` | Arduino example for ESP32. |
| `Images/` | Product photos. |

## standards/ — public standards (TOTP, USB HID)

| File | Pages | What it is |
|---|---|---|
| `rfc4226_hotp.txt` | — | RFC 4226 HOTP: HMAC-SHA1 counter-based OTP, dynamic truncation (§5.3), test vectors (Appendix D). TOTP is built on it. |
| `rfc6238_totp.txt` | — | RFC 6238 TOTP: time step, T0, test vectors (Appendix B). Note: the SHA-256/SHA-512 vectors use 32-/64-byte seeds (`seed32`/`seed64` in the Appendix A code), not the 20-byte seed shown in the table; SHA-1 vectors use the 20-byte seed. |
| `hid_class_spec_1_11.pdf` + `.txt` | 97 | USB Device Class Definition for HID 1.11: HID descriptors, report descriptor syntax, class requests, boot protocol, boot keyboard report format (Appendix B, F.3). |
| `hid_usage_tables_1_7.pdf` + `.txt` | 441 | USB HID Usage Tables 1.7 (Nov 2025): usage IDs; ch. 10 "Keyboard/Keypad Page (0x07)" has the key codes needed to type passwords. |
