# CubeMX2 setup: USB device, crypto peripherals, SPI1 DMA

Instructions for the user (hardware configuration is done in STM32CubeMX2, `firmware/inkvault.ioc2`).
Written 2026-11-22 for CubeMX2 1.2.0 / HAL2 2.1.0. Menu names in CubeMX2 may differ slightly; the
required *result* is what matters, and the agent checks the generated code afterwards.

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
| **HASH** | SHA-1, SHA-256 and **HMAC** | TOTP (HMAC-SHA1), KDF, integrity |
| **AES** | ECB/CBC, CTR, **GCM/GMAC** | vault record encryption (AES-GCM) |
| **SAES** | enabled (same AES HAL; key select **DHUK**, wrapped key mode allowed) | wrapping the vault key with the device-unique key |
| **PKA** | enabled | ECDSA/ECDH (SSH agent, FIDO2 later) |
| ~~CCB~~ | **leave disabled** (see review below) | — |

Expected in `stm32c5xx_hal_conf.h`: `USE_HAL_RNG_MODULE`, `USE_HAL_HASH_MODULE`,
`USE_HAL_AES_MODULE`, `USE_HAL_PKA_MODULE`, `USE_HAL_CCB_MODULE` = 1, plus the algorithm switches
(`USE_HAL_AES_GCM_GMAC_ALGO`, `USE_HAL_AES_CTR_ALGO`, `USE_HAL_AES_ECB_CBC_ALGO`, HASH HMAC).

## 5. Review of the first generation (2026-11-23)

Checked by the agent: CK48 = HSE ✓, USB device without middleware ✓ (handle
`mx_usb_drd_fs_device_gethandle()`, IRQ handler generated), RNG/HASH/AES/SAES/PKA initialised ✓,
SPI1 TX linked to LPDMA1 CH0 ✓, app hooks in `main.c` / `CMakeLists.txt` untouched ✓.
CubeMX2 **does** generate IRQ handlers for USB, LPDMA1 CH0 and SPI1 in this version.

Still to fix in CubeMX2:

| Item | Found | Needed |
|---|---|---|
| LPDMA1 CH0 trigger | `HAL_LPDMA1_TRIGGER_COMP1_OUT`, single burst, rising edge | **Trigger: none / disabled.** With a trigger every burst waits for COMP1, which is not used, so the transfer would never run. Until fixed, the firmware detects it and sends frames with blocking SPI. |
| AES algorithms | only ECB/CBC | also **CTR** and **GCM/GMAC** (`USE_HAL_AES_CTR_ALGO`, `USE_HAL_AES_GCM_GMAC_ALGO`) for vault records |

Accepted as generated: NVIC priorities 0 for USB, LPDMA1 CH0 and SPI1 (instead of 6/7) — fine,
no nesting problems; SAES gets a zero 128-bit software key at init — unused, the vault will use
DHUK; RNG/SAES/PKA kernel clock = CK48 (HSE 48 MHz).

**CCB** is mutually exclusive in CubeMX2 with HASH, SAES, RNG and PKA: the CCB driver takes
exclusive ownership of PKA + SAES + RNG to run protected ECDSA/RSA with keys that never exist in
clear. We need direct HASH/SAES/RNG/PKA now, so CCB stays off; it is only relevant for the FIDO2
stretch goal and will be revisited then.

## 6. Generate and hand over

1. Generate the code (CMake project, same location `firmware/inkvault_cmake`).
2. Tell the agent. It will diff `generated/`, check clocks/pins/IRQs, re-add the app hooks if the
   generator touched `main.c` / `CMakeLists.txt`, build and flash.

What the agent then writes (not CubeMX2): `USB_DRD_FS_IRQHandler` and `LPDMA1_CHx_IRQHandler`
(CubeMX2 does not generate IRQ handlers in this project), the USB device stack, SPI DMA transfers in
the e-paper driver and the crypto wrappers.
