# Third-party components

InkVault's own code is under the MIT license ([LICENSE](LICENSE)). This file lists everything in the
repository, or used by it, that comes from someone else, and the license it keeps.

## 1. Inside the firmware (built into the device image)

| Component | Version | License | Where | How it is used |
|---|---|---|---|---|
| STM32C5 HAL2 / LL drivers (STMicroelectronics) | 2.1.0 | BSD-3-Clause | `firmware/inkvault_cmake/stm32c5xx_drivers/` | Peripheral drivers (USB, AES, SAES, HASH, RNG, PKA, flash, timers, SPI, DMA). Unmodified. |
| STM32C5 device family pack (STMicroelectronics) | 2.1.0 | BSD-3-Clause | `firmware/inkvault_cmake/stm32c5xx_dfp/` | Register definitions, startup code, linker script base. Unmodified. |
| STM32 syscalls utility (STMicroelectronics) | 2.0.0 | BSD-3-Clause | `firmware/inkvault_cmake/utilities/syscalls/` | newlib system call stubs. Unmodified. |
| STM32CubeMX2 generated code (STMicroelectronics) | STM32CubeMX2 1.0 | BSD-3-Clause | `firmware/inkvault_cmake/generated/` | Clock, pin and peripheral set-up generated from `firmware/inkvault.ioc2`. |
| CMSIS-Core(M) (Arm) | 6.1 | Apache-2.0 | `firmware/inkvault_cmake/arch/cmsis/` | Cortex-M33 core headers. Unmodified. |
| QR Code generator library, C version (Project Nayuki) | 1.8.0 | MIT | `firmware/inkvault_cmake/app/third_party/qrcodegen/` | QR codes of public data (a site address) on the e-paper. Unmodified, see `VERSION.txt`. |
| Terminus Font (Dimitar Toshkov Zhekov) | — | SIL Open Font License 1.1 | `firmware/inkvault_cmake/app/gfx/ivg/ivg_fonts.c`, licence in `LICENSE-TerminusFont.txt` | Main UI fonts, converted to the device's bitmap format. The font is not renamed and keeps its licence. |
| DejaVu Sans Mono Bold (DejaVu fonts team, based on Bitstream Vera) | system copy | Bitstream Vera / DejaVu fonts license (free to embed and redistribute) | `firmware/inkvault_cmake/app/gfx/fonts.c` (made by `firmware/tools/gen_font.py`) | 8×16 bitmap font of the display test pattern (rendered from the font by the tool). |
| EFF Large Wordlist (Electronic Frontier Foundation) | 2016 | CC BY 3.0 US | `firmware/tools/data/eff_large_wordlist.txt`, encoded into `firmware/inkvault_cmake/app/gen/wordlist_eff.c` | Diceware passphrases and the six backup words. Words unchanged, only re-encoded; see `firmware/tools/data/README.md`. |
| WeAct Studio 2.9" e-paper example code | — | published by WeAct Studio as example code for the module, no licence stated | `firmware/inkvault_cmake/app/epd_ssd1680.c` | The SSD1680 start-up sequence and one optional partial-refresh waveform table (`EPD_LUT_WEACT`, not the default) follow WeAct's example. The driver itself is InkVault's own code. |

The Vix fox, the ink-drop logo and the other e-paper graphics in `firmware/inkvault_cmake/app/gfx/ivg/`
are InkVault's own work (MIT).

## 2. Computer side (`host/`, `demo/`, `release/`, `firmware/tools/`)

No third-party source code is copied into these directories. They use libraries and programs that are
installed separately (system packages or `pip`); `release/install.sh` lists what is missing and never
installs anything itself.

| Component | License | Used by | Needed for |
|---|---|---|---|
| Python 3 | PSF License | everything | required |
| pyserial | BSD-3-Clause | link library, tools | required (talking to the device) |
| PyGObject + AT-SPI (`gir1.2-atspi-2.0`, `at-spi2-core`) | LGPL-2.1-or-later | `host/inkvault_agent/perceive/atspi.py` | reading windows (autofill) |
| cryptography (pyca) | Apache-2.0 or BSD-3-Clause | encrypted link (`SECURE=ON`), `inkvault_link.py decrypt`, security tests | optional |
| jsonschema | MIT | fill-plan schema check | optional (the link library checks plans anyway) |
| Pillow | MIT-CMU (HPND) | `firmware/tools/fb_png.py`, `screens.py`, `gen_font.py` | developer tools only |
| Tesseract OCR | Apache-2.0 | `host/inkvault_agent/perceive/ocr.py` | optional, windows without accessibility |
| grim / gnome-screenshot | MIT / GPL-2.0-or-later | OCR screenshots | optional |
| zbar (`zbarimg`) | LGPL-2.1-or-later | 2FA set-up from a QR image | optional |
| libqrencode | LGPL-2.1-or-later | `demo/qr.py` (loaded with ctypes) | optional, demo sites only |
| libnotify (`notify-send`) | LGPL-2.1-or-later | desktop notifications | optional |
| OpenSC, pcsc-lite, libccid | LGPL-2.1-or-later / BSD-3-Clause / LGPL-2.1-or-later | smart card and SSH (`CCID=ON`) | optional |
| Firefox or Chromium | MPL-2.0 / BSD-3-Clause | the app window | optional |

## 3. Optional local AI (downloaded by `host/tools/ai_setup.sh`, not in this repository)

| Component | License | Source |
|---|---|---|
| llama.cpp (tag b12823) | MIT | github.com/ggml-org/llama.cpp |
| Qwen3-1.7B (GGUF, Q4_K_M) | Apache-2.0 | huggingface.co/unsloth/Qwen3-1.7B-GGUF |
| Qwen3-0.6B (GGUF, Q8_0) | Apache-2.0 | huggingface.co/Qwen/Qwen3-0.6B-GGUF |
| SmolVLM-500M-Instruct (GGUF, Q8_0, with mmproj) | Apache-2.0 | huggingface.co/ggml-org/SmolVLM-500M-Instruct-GGUF |

`ai_setup.sh` pins the llama.cpp commit and checks the sha256 of every model file. The field classifier
in `host/inkvault_agent/data/fieldclf.json` is InkVault's own, trained on synthetic data made by
`host/eval/fieldclf/gen.py`.

## 4. Build and development tools (not distributed)

Arm GNU Toolchain (GPL-3.0 with runtime exceptions; newlib-nano: BSD-style licences), CMake
(BSD-3-Clause), Ninja (Apache-2.0), STM32CubeMX2 and STM32CubeProgrammer (STMicroelectronics, own
licence), OpenOCD (GPL-2.0-or-later), dfu-util (GPL-2.0-or-later), gdb-multiarch (GPL-3.0-or-later).
These are only used to build and flash; nothing from them is part of the repository. The device image
links newlib-nano from the toolchain.

## 5. Documents

Vendor datasheets and reference manuals are not part of the repository (copyright of their owners).
`datasheets/INDEX.md` and `datasheets/FILES.md` only list them; get them from the vendors' websites.
