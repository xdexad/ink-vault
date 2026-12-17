# CubeMX2 setup: USB device, crypto peripherals, SPI1 DMA

Hardware configuration steps (the configuration is done in STM32CubeMX2, `firmware/inkvault.ioc2`).
Written for CubeMX2 1.2.0 / HAL2 2.1.0. Menu names in CubeMX2 may differ slightly; the
required *result* is what matters; check the generated code afterwards.

> **Do not touch** anything in the security / option-byte area: RDP, option bytes, BOOT_LOCK,
> product state, TrustZone, OEM keys, HDP, watchdog option bits. Nothing below needs them.

## 0. Before you start

- Keep all existing settings (SPI1, USART2, GPIOs, LSE drive HIGH, RTC on LSE).
- RTC: keep "generate init, **do not call**" as it is now (the app calls it).

## 1. Clocks

| Item | Setting | Why |
|---|---|---|
| USB kernel clock **CK48SEL** | **HSE** (48 MHz crystal) | Crystal accuracy, USB needs 48 MHz ±0.25 %. No CRS / HSI48 needed. If CubeMX2 refuses HSE, use **PSIDIV3** (PSI locked to HSE, 144/3 = 48 MHz). |
| CRS | **leave disabled** | Not needed with HSE (this replaces the earlier "HSI48 + CRS" plan). |
| RNG clock | whatever CubeMX2 proposes when RNG is enabled (HSIDIV3 = 48 MHz, enable HSIDIV3 if asked) | RNG noise source clock. |
| APB2 | unchanged (144 MHz) | USB needs APB2 ≥ 12 MHz. |

## 2. USB (USB DRD FS) — device

| Item | Setting |
|---|---|
| Peripheral | USB (DRD FS), mode **Device** |
| Pins | **PA11 = USB_DM, PA12 = USB_DP** (CN13) |
| Middleware | **none** (do not enable USBX or any USB device class middleware — we use our own stack on HAL PCD) |
| Speed | Full speed |
| Endpoints | 8 |
| SOF, LPM, Battery charging (BCD), VBUS sensing | **all disabled** |
| Bulk double buffer | disabled |
| Register callbacks | disabled (the app overrides the weak HAL callbacks) |
| Init function | generate **and call** (only `HAL_PCD_Init`/config; the app starts the device) |
| NVIC | **USB_DRD_FS global interrupt enabled**, preemption priority **6** |

## 3. SPI1 TX DMA (LPDMA)

| Item | Setting |
|---|---|
| SPI1 | unchanged (master, TX-only, prescaler 32, mode 0, 8-bit) |
| DMA for SPI1 TX | **enabled**, controller **LPDMA1**, any free channel (e.g. **channel 0**), request `SPI1_TX` |
| Direction | memory → peripheral |
| Source (memory) | increment **on**, data width **byte** |
| Destination (SPI1_TXDR) | increment **off**, data width **byte** |
| Mode | normal (not circular), priority low or medium |
| NVIC | **LPDMA1 channel N global interrupt enabled**, priority **7** |

Result expected in `stm32c5xx_hal_conf.h`: `USE_HAL_SPI_DMA 1`, `USE_HAL_DMA_MODULE 1`.

## 4. Crypto peripherals

Enable each as a plain peripheral (no middleware), init function generated **and called**,
interrupts **not** needed for now (polling).

| Peripheral | Settings to enable | Used for |
|---|---|---|
| **RNG** | enabled, NIST-compliant (default) configuration, clock error detection on | passwords, keys, nonces, SAES needs it |
| **HASH** | SHA-1, SHA-256, SHA-512 and **HMAC** | TOTP (HMAC-SHA1/256/512), PIN hashing, backup key (PBKDF2) |
| **AES** | ECB/CBC, CTR, **GCM/GMAC** | vault record encryption (AES-GCM) |
| **SAES** | enabled (same AES HAL; key select **DHUK**, wrapped key mode allowed) | wrapping the vault key with the device-unique key |
| **PKA** | enabled | ECDH P-256 (link pairing), ECDSA / ECDH P-256 and P-384 (smart-card keys) |
| ~~CCB~~ | **leave disabled** (see review below) | — |

Expected in `stm32c5xx_hal_conf.h`: `USE_HAL_RNG_MODULE`, `USE_HAL_HASH_MODULE`,
`USE_HAL_AES_MODULE`, `USE_HAL_PKA_MODULE` = 1 (`USE_HAL_CCB_MODULE` = 0), plus the algorithm switches
(`USE_HAL_AES_GCM_GMAC_ALGO`, `USE_HAL_AES_ECB_CBC_ALGO`, HASH HMAC). CTR is not needed.

## 5. Review of the first generation

Checked after generation: CK48 = HSE ✓, USB device without middleware ✓ (handle
`mx_usb_drd_fs_device_gethandle()`, IRQ handler generated), RNG/HASH/AES/SAES/PKA initialised ✓,
SPI1 TX linked to LPDMA1 CH0 ✓, app hooks in `main.c` / `CMakeLists.txt` untouched ✓.
CubeMX2 **does** generate IRQ handlers for USB, LPDMA1 CH0 and SPI1 in this version.

Fixed in a later generation:

| Item | First generation | Now |
|---|---|---|
| LPDMA1 CH0 trigger | `HAL_LPDMA1_TRIGGER_COMP1_OUT`: every burst waited for COMP1, which is not used, so the transfer never ran | **Trigger: none.** The firmware still detects a trigger and falls back to blocking SPI ([st-errata.md](../st-errata.md) IV-ERR-003). |
| AES algorithms | only ECB/CBC | ECB/CBC and **GCM/GMAC** (`USE_HAL_AES_GCM_GMAC_ALGO`) for the vault records |

Accepted as generated: NVIC priorities 0 for USB, LPDMA1 CH0 and SPI1 (instead of 6/7) — fine,
no nesting problems; SAES gets a zero 128-bit software key at init — unused, the vault will use
DHUK; RNG/SAES/PKA kernel clock = CK48 (HSE 48 MHz).

**CCB** is mutually exclusive in CubeMX2 with HASH, SAES, RNG and PKA: the CCB driver takes
exclusive ownership of PKA + SAES + RNG to run protected ECDSA/RSA with keys that never exist in
clear. We need direct HASH/SAES/RNG/PKA now, so CCB stays off; it is only relevant for the FIDO2
stretch goal and will be revisited then.

## 6. Generate and hand over

1. Generate the code (CMake project, same location `firmware/inkvault_cmake`).
2. Diff `generated/`, check clocks, pins and IRQs, re-add the app hooks if the generator touched
   `main.c` / `CMakeLists.txt`, then build and flash.

Written by hand in `app/` (not CubeMX2): the USB device stack, SPI DMA transfers in the e-paper driver
and the crypto wrappers.
