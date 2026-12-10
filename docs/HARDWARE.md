# InkVault hardware

## Board

| Item | Value |
|---|---|
| Board | NUCLEO-C5A3ZG (MB2310 rev B02), Nucleo-144 |
| MCU | STM32C5A3ZGT6 — Cortex-M33 144 MHz, 1 MB flash, 256 KB RAM, LQFP144, DEV_ID 0x45A rev Z |
| Debugger | on-board STLINK-V3EC: SWD + Virtual COM port (USART2) |
| Clocks | HSE 48 MHz crystal → PSI → SYSCLK 144 MHz; LSE 32.768 kHz crystal (drive HIGH — LOW is forbidden by the errata) → RTC |
| Power | JP1 [1-2] = 5 V from the ST-LINK USB (CN1). The second USB-C (CN13) is the MCU's USB FS device. With JP1 on [7-8] the board takes its 5 V from CN13 instead (USB1, up to 500 mA, UM3616 §7.4.1), so one cable to the computer is enough; CN1 is then needed only for flashing and the console. The development board runs with [1-2]; [7-8] is not tested yet |

The Nucleo has no backup battery: the RTC keeps its time across resets and Standby, but not across a
power loss (set it again from the computer or with `time set`).

## Pin map

| Function | Pin | Arduino | Notes |
|---|---|---|---|
| Console TX / RX | PA2 / PA3 | — | USART2 AF7, ST-LINK VCP, 115200 8N1 |
| E-paper SCK | PA5 | D13 | SPI1 AF5, TX-only master, 4.5 MHz. Also drives LD1 (green LED) |
| E-paper MOSI (SDA) | PA7 | D11 | SPI1 AF5 |
| E-paper CS | PB5 | D10 | GPIO out, idle high |
| E-paper D/C | PC6 | D9 | GPIO out |
| E-paper RES | PA9 | D8 | GPIO out, idle high |
| E-paper BUSY | PA8 | D7 | GPIO in, high = busy |
| BTN1 drive / in | PH4 / PH5 | A0 / A1 | input pull-up, EXTI line 5 |
| BTN2 drive / in | PB0 / PA4 | A3 / A2 | input pull-up, EXTI line 4 |
| BTN3 drive / in | PA10 / PB3 | D2 / D3 | input pull-up, EXTI line 3 (PB3 = SWO, trace not used) |
| BTN4 drive / in | PB4 / PA0 | D5 / D4 | input pull-up, EXTI line 0, **PA0 = WKUP** (wake from Standby) |
| LD2 red LED | PG1 | — | active low |
| LD3 blue LED | PG2 | — | active low |
| USB FS D- / D+ | PA11 / PA12 | — | CN13, USB device (keyboard, link, drive, optional smart card) |
| SWD | PA13 / PA14 | — | debug, never reconfigured |
| (unused) USER button | PC13 | — | not used: transitions on PC13 disturb the LSE (errata ES0677 `Die482_ES_24`) |

Buttons: each button sits between a "drive" GPIO held LOW and an input with pull-up (pressed = LOW).
Debounce 25 ms in software, then a gesture engine (short, double, long, repeat, chord).

## Physical layout

The e-paper is mounted **portrait** (firmware rotation 3, 128 × 296). The four buttons sit beside the
**lower part** of the screen, two per side, used with both thumbs:

```
   ┌──────────────┐
   │   content    │
   │              │
B1 │ [B1]    [B4] │ B4      left thumb: B1 (upper), B2 (lower)
B2 │ [B2]    [B3] │ B3      right thumb: B4 (upper), B3 (lower)
   └──────────────┘
```

On-screen soft-key labels sit next to each button (ATM-style soft keys).

Connect the display **before** powering the board: the panel draws a current spike on refresh, and
hot-plugging it trips the Nucleo's over-current protection.

## Display

WeAct Studio 2.9" **black/white/red** e-paper, SSD1680 controller, 128 × 296, 4-wire SPI (write only).
Two RAM planes: BW (`0x24`, 1 = white) and RED (`0x26`, 1 = red).

| Refresh | How | Time | Use |
|---|---|---|---|
| FULL | OTP waveform, both planes, `0x22 0xF7` | ~21 s, flashes | boot, lock, sleep, PIN denied / vault wiped, idle cleanup, panel restore, error retry; the only way to show red |
| fast B/W cleanup | inverted partial + normal partial | ~1.6 s | after a secret was on screen, and after many partial refreshes once there is no input |
| PARTIAL | custom b/w LUT, RED RAM = previous image, `0x22 0xCC` | ~0.77 s, no flash | every UI change |

Red content is drawn into the red plane and becomes visible at the next FULL refresh; it stays on the
panel during partial refreshes.

PARTIAL LUT: in display mode 2 the LUT is chosen by (RED RAM bit, BW RAM bit) = (old, new) pixel
(SSD1680 tables 6-4/6-5): LUT0 B→B, LUT1 B→W, LUT2 W→B, LUT3 W→W. The vendor's b/w LUT drives unchanged
pixels with short "keep" pulses (LUT0 VSH1, LUT3 VSL); on this B/W/R panel that erases red (red pixels
are white in the BW plane → VSL every refresh) and tints black areas red. The default is therefore
`EPD_LUT_KEEP` (LUT0 = LUT3 = no drive, only changed pixels move); `epd lut weact` on the development
console selects the vendor's LUT for comparison.

Frame planes (2 × 4736 B) are streamed by LPDMA1 CH0 (`HAL_SPI_Transmit_DMA`); commands stay blocking
(a few bytes). If the DMA channel has a hardware trigger configured, the driver falls back to blocking
SPI (`info` shows which).

The driver is a non-blocking state machine: a FULL refresh after partials (the custom LUT must be
replaced by the OTP waveform), after `epd sleep` or after an error first runs the hardware reset + init
sequence step by step, then sends the frame and waits for BUSY with a 45 s timeout. Errors are
reported once; the app retries with a FULL refresh up to 3 times. Animations are limited by the panel,
not the CPU: at most about one frame per second with PARTIAL, and every partial adds ghosting.

## Bill of materials

| Qty | Part | Notes |
|---|---|---|
| 1 | NUCLEO-C5A3ZG (MB2310) | STM32C5A3ZG board with the on-board STLINK-V3EC debugger |
| 1 | WeAct Studio 2.9" e-paper module, black/white/red | SSD1680 controller, 128 × 296, 4-wire SPI; 8 pins: VCC, GND, SDA, SCL, CS, D/C, RES, BUSY |
| 4 | momentary push buttons (tactile switches) | B1–B4; no resistors needed (internal pull-ups, see the pin map) |
| about 16 | jumper wires | 8 for the e-paper, 2 per button |
| 2 | USB-C cables (data-capable) | CN1: power, debugger and console; CN13: the InkVault USB device to the computer (one cable is enough with JP1 on [7-8], see Board) |

Optional: a perfboard or a breadboard to hold the buttons beside the screen. The e-paper takes its power from
the Nucleo's 3V3 and GND pins.

## Block diagram

System view:

```
 ┌──────────── computer ────────────┐               ┌──────────────── NUCLEO-C5A3ZG ────────────────┐
 │                                  │   USB-C CN1   │                                               │
 │ build / flash tools, console     │◄─────────────►│ STLINK-V3EC: SWD (PA13/PA14), VCP (USART2)    │
 │                                  │               │                                               │
 │ desktop app inkvaultd            │   USB-C CN13  │ USB FS device (PA11/PA12), composite:         │
 │  + agent with the local AI       │◄─────────────►│  HID keyboard · CDC link · MSC drive          │
 │    field classifier, link lib    │               │  (+ CCID smart card, + CDC console in dev)    │
 └──────────────────────────────────┘               │                                               │
                                                    │ SPI1 + LPDMA1 ──► WeAct 2.9" e-paper, SSD1680 │
                                                    │ GPIO ◄── B1 B2 B3 B4 push buttons             │
                                                    │ GPIO ──► LD2 red, LD3 blue                    │
                                                    │ LSE 32.768 kHz crystal ──► RTC                │
                                                    └───────────────────────────────────────────────┘
```

Inside the MCU (peripheral → firmware module in `firmware/inkvault_cmake/app/`):

```
 ┌─────────────────────────── STM32C5A3ZG, Cortex-M33 144 MHz ────────────────────────────┐
 │                                                                                        │
 │  USART2 ────────────── console.c: console on the ST-LINK VCP, 115200 8N1               │
 │  USB FS ────────────── usb/: usb_kbd (HID keyboard), usb_cdc (link, dev console),      │
 │                        usb_msc + ramdisk.c (drive, unlocked only), ccid/ (option)      │
 │  SPI1 + LPDMA1 CH0 ─── epd_ssd1680.c, display.c ──► e-paper (CS, D/C, RES, BUSY: GPIO) │
 │  GPIO + EXTI ───────── buttons.c (B1–B4, gestures), leds.c (LD2, LD3)                  │
 │  RTC + LSE ─────────── rtc_clock.c ──► 2FA codes, lock-screen clock                    │
 │  TAMP ──────────────── tamp.c: HSE, RTC overflow, crypto faults ──► hardware erase     │
 │                        of SRAM2, backup registers, crypto state                        │
 │  PWR ───────────────── pvd.c (lock on supply drop), power.c (Standby, wake on PA0)     │
 │  RAMCFG ────────────── fault.c: SRAM erase before restart after a crash                │
 │  MPU ───────────────── mpu.c: kernel RAM, vault flash privileged; RAM not executable   │
 │  SAES + DHUK ───────── crypto/: PIN key bound to this chip                             │
 │  AES ───────────────── crypto/: AES-256-GCM vault records and link frames              │
 │  HASH ──────────────── crypto/, otp/, backup/: SHA-256, HMAC, TOTP, PBKDF2             │
 │  PKA ───────────────── crypto/ecc_p256.c: ECDH / ECDSA P-256 (pairing, smart card)     │
 │  RNG ───────────────── keys, nonces, PIN grid, generator (gen/), backup words          │
 │  Flash bank 1 ──────── firmware, 0x0800 0000                                           │
 │  Flash bank 2 ──────── vault log: storage/nvm.c, vault/vlog.c; 64 × 8 KB, 0x0808 0000  │
 │  SRAM1 / SRAM2 ─────── working memory / secrets: key, RAM disk, decrypted (SRAM2)      │
 │                                                                                        │
 │  application: ui/ (screens), vault/ (entries, history, typing), link/ (protocol, fill  │
 │  policy, pairing), otp/, gen/, backup/, ccid/                                          │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```
